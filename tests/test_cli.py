"""Runs the command line against the recorded demo account and against moto."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import boto3
import pytest
from freezegun import freeze_time

from aws_resource_audit.cli import main

ROOT = Path(__file__).parent.parent
# CI points this at an account it has just built, to check the recording against the real thing.
DEMO = Path(os.environ.get("DEMO_CAPTURE", ROOT / "demo" / "captured"))
SECRETS = ("demo-database-password", "demo-function-secret")


def demo(*extra: str) -> list[str]:
    return [
        "audit",
        "--config",
        str(ROOT / "demo" / "audit.yml"),
        "--snapshot",
        str(DEMO / "current.json"),
        *extra,
    ]


STATE = ("--terraform-state", str(DEMO / "terraform.tfstate"))
BASELINE = ("--baseline", str(DEMO / "baseline.json"))


def run_json(capsys, *arguments: str) -> tuple[int, dict]:
    code = main([*arguments, "--format", "json"])
    return code, json.loads(capsys.readouterr().out)


def test_freshly_applied_infrastructure_has_no_drift(capsys):
    """The state came from a real OpenTofu apply and the snapshot from reading the result."""
    _, body = run_json(
        capsys, "audit", "--snapshot", str(DEMO / "baseline.json"), *STATE, "--fail-on", "none"
    )
    drift = body["drift"]
    assert drift["expected"] == drift["in_sync"] == 17
    assert {i["rule"] for i in drift["items"]} == {"drift-unmanaged"}


def test_changes_made_by_hand_are_found_as_changes_and_as_drift(capsys):
    code, body = run_json(capsys, *demo(*STATE, *BASELINE))
    assert code == body["exit_code"] == 1

    changed = {(c["rule"], c["subject"]["name"], c["severity"]) for c in body["changes"]["items"]}
    assert changed == {
        ("resource-changed", "app", "high"),
        ("resource-changed", "demo-example-exports", "high"),
        ("resource-changed", "main", "medium"),
        ("resource-added", "model-test", "medium"),
        ("resource-changed", "api-1", "low"),
        ("resource-changed", "resize", "low"),
        ("resource-removed", "app/requests", "low"),
    }
    drifted = {i["address"]: i["rule"] for i in body["drift"]["items"] if i["address"]}
    assert drifted == {
        "aws_security_group.app": "drift-changed",
        'aws_s3_bucket.data["exports"]': "drift-changed",
        "aws_db_instance.main": "drift-changed",
        'module.worker["api"].aws_instance.this[1]': "drift-changed",
        "aws_lambda_function.resize": "drift-changed",
        "aws_cloudwatch_log_group.app": "drift-missing",
    }


def test_auto_scaling_churn_is_not_a_change(capsys):
    _, body = run_json(capsys, *demo(*BASELINE))
    churn = {
        (c["manager"], c["type"]): (c["added"], c["removed"]) for c in body["changes"]["churn"]
    }
    assert churn["auto-scaling-group web", "ec2/instance"] == (1, 1)


def test_secrets_in_the_state_reach_no_output(tmp_path, capsys):
    state = (DEMO / "terraform.tfstate").read_text()
    assert all(secret in state for secret in SECRETS), "the fixture must hold the secrets"
    main(demo(*STATE, *BASELINE, "--output-dir", str(tmp_path)))
    outputs = [capsys.readouterr().out, *(p.read_text() for p in tmp_path.iterdir())]
    assert len(outputs) == 5
    for text in outputs:
        assert not any(secret in text for secret in SECRETS)


def test_diff_command(capsys):
    before, after = str(DEMO / "baseline.json"), str(DEMO / "current.json")
    code, body = run_json(capsys, "diff", before, after)
    assert code == 1
    assert body["findings"] is None
    assert main(["diff", before, before]) == 0
    assert "No meaningful changes." in capsys.readouterr().out


def test_live_audit_writes_every_report(aws, tmp_path, capsys):
    boto3.client("ec2").allocate_address(Domain="vpc")
    code = main(["audit", "--region", "us-east-1", "--output-dir", str(tmp_path / "out")])
    assert code == 0
    assert "Elastic IP is not in use" in capsys.readouterr().out
    assert {p.name for p in (tmp_path / "out").iterdir()} == {
        "report.html",
        "report.json",
        "report.md",
        "snapshot.json",
    }


def test_a_database_recreated_under_its_old_name_is_reported(aws, tmp_path, capsys):
    client = boto3.client("rds")
    paths = [str(tmp_path / name) for name in ("before.json", "after.json")]
    # moto takes the creation date from the clock.
    for path, day in zip(paths, ("2026-05-01", "2026-05-02"), strict=True):
        with freeze_time(day):
            client.create_db_instance(
                DBInstanceIdentifier="orders",
                DBInstanceClass="db.t3.micro",
                Engine="postgres",
                AllocatedStorage=20,
            )
            assert main(["snapshot", "--region", "us-east-1", path]) == 0
            client.delete_db_instance(DBInstanceIdentifier="orders", SkipFinalSnapshot=True)
    capsys.readouterr()
    code, body = run_json(capsys, "diff", *paths)
    (change,) = body["changes"]["items"]
    assert (code, change["rule"], change["severity"]) == (1, "resource-replaced", "high")


def incomplete_snapshot(tmp_path: Path) -> str:
    body = json.loads((DEMO / "baseline.json").read_text())
    entry = next(c for c in body["coverage"] if c["type"] == "rds/db-instance")
    entry["status"] = "failed"
    entry["gaps"] = [
        {
            "operation": "DescribeDBInstances",
            "reason": "throttled",
            "code": "Throttling",
            "message": "Rate exceeded",
            "field": "",
            "resources": 0,
        }
    ]
    path = tmp_path / "incomplete.json"
    path.write_text(json.dumps(body))
    return str(path)


def test_incomplete_audit_has_its_own_exit_code(tmp_path, capsys):
    path = incomplete_snapshot(tmp_path)
    assert main(["audit", "--snapshot", path]) == 3
    assert "INCOMPLETE" in capsys.readouterr().out
    assert main(["audit", "--snapshot", path, "--allow-incomplete"]) == 0
    assert "INCOMPLETE" in capsys.readouterr().out, "allowing gaps does not hide them"


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["audit", "--snapshot", "/nonexistent.json"], "cannot read snapshot"),
        (["audit", "--config", "/nonexistent.yml"], "cannot read"),
        (demo("--region", "us-east-1"), "not with --snapshot"),
        (demo("--profile", "audit"), "not with --snapshot"),
        (["audit", "--region", "mars"], "not a region name"),
        (["audit", "--region", "us-east-1", "--fail-on", "severe"], "unknown severity"),
        (["audit", "--region", "us-east-1", "--profile", "nope"], "could not be found"),
    ],
)
def test_user_errors_exit_2_with_one_line(arguments, message, capsys):
    assert main(arguments) == 2
    error = capsys.readouterr().err
    assert message in error
    assert len(error.splitlines()) == 1


def test_no_region_is_an_error(monkeypatch, capsys):
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    assert main(["audit"]) == 2
    assert "--region" in capsys.readouterr().err


def test_missing_credentials_exit_4(monkeypatch, capsys):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    assert main(["audit", "--region", "us-east-1"]) == 4
    assert "cannot authenticate to AWS" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema_version": 2}, "schema 2"),
        ({"schema_version": None}, "not a snapshot"),
        ({"coverage": None}, "is damaged"),
    ],
)
def test_snapshots_from_elsewhere_are_refused(tmp_path, capsys, change, message):
    body = json.loads((DEMO / "baseline.json").read_text()) | change
    path = tmp_path / "s.json"
    path.write_text(json.dumps(body))
    assert main(["audit", "--snapshot", str(path)]) == 2
    assert message in capsys.readouterr().err


def test_colour_is_for_terminals_and_can_be_turned_off(capsys, monkeypatch):
    main(demo())
    assert "\x1b[" not in capsys.readouterr().out
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    main(demo())
    assert "\x1b[" in capsys.readouterr().out
    monkeypatch.setenv("NO_COLOR", "1")
    main(demo())
    assert "\x1b[" not in capsys.readouterr().out


def test_a_reader_that_stops_early_does_not_change_the_outcome():
    """As in: aws-resource-audit audit ... | head -1"""
    reader, writer = os.pipe()
    os.close(reader)
    command = [sys.executable, "-m", "aws_resource_audit", *demo(*BASELINE)]
    result = subprocess.run(command, stdout=writer, stderr=subprocess.PIPE, text=True, check=False)
    os.close(writer)
    assert (result.returncode, result.stderr) == (1, "")


def test_a_crash_is_not_mistaken_for_findings(monkeypatch, capsys):
    def crash(*_: object) -> None:
        raise ZeroDivisionError

    monkeypatch.setattr("aws_resource_audit.cli.build_report", crash)
    assert main(demo()) == 5
    assert "ZeroDivisionError" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["audit", "diff"])
def test_the_baseline_is_not_replaced(command, tmp_path, capsys):
    """The report may say to keep the baseline, and by then it would be gone."""
    baseline, current = tmp_path / "snapshot.json", str(DEMO / "current.json")
    baseline.write_bytes((DEMO / "baseline.json").read_bytes())
    # Written differently, but the same file.
    same = str(tmp_path / ".." / tmp_path.name / "snapshot.json")
    arguments = {
        "audit": ["audit", "--snapshot", current, "--baseline", same],
        "diff": ["diff", same, current],
    }[command]
    assert main([*arguments, "--output-dir", str(tmp_path)]) == 2
    assert "Copy it to another folder first" in capsys.readouterr().err
    assert baseline.read_bytes() == (DEMO / "baseline.json").read_bytes()
    assert main([*arguments, "--output-dir", str(tmp_path / "next")]) == 1


def test_an_unwritable_output_folder_is_a_usage_error(tmp_path, capsys):
    (tmp_path / "file").touch()
    assert main(demo("--output-dir", str(tmp_path / "file" / "out"))) == 2
    assert "Not a directory" in capsys.readouterr().err
