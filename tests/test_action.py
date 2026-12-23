"""Runs the GitHub Action's script with a stand-in for docker that runs the installed tool."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from builders import NOW, resource, security_group, snapshot, tcp

from aws_resource_audit import snapshot as snapshots
from aws_resource_audit.model import Snapshot, Status

ROOT = Path(__file__).parent.parent
# Skips the options of "docker run" and runs what follows the image name. The workspace is the
# working folder here as it is in the container, so relative paths mean the same.
DOCKER = f"""#!/usr/bin/env bash
while [[ $1 != aws-resource-audit:action ]]; do shift; done
shift
printf '%s\\n' "$@" > "$RUNNER_TEMP/arguments"
exec "{sys.executable}" -m aws_resource_audit "$@"
"""


@dataclass
class Run:
    code: int
    outputs: dict[str, str]
    log: str
    arguments: list[str]


class Runner:
    def __init__(self, folder: Path):
        self.workspace, self.temp = folder / "work", folder / "temp"
        for path in (self.workspace, self.temp / "bin"):
            path.mkdir(parents=True)
        (self.temp / "bin" / "docker").write_text(DOCKER)
        (self.temp / "bin" / "docker").chmod(0o755)

    def run(self, **inputs: str) -> Run:
        given = {name.upper(): value for name, value in inputs.items()}
        declared = yaml.safe_load((ROOT / "action.yml").read_text())["inputs"]
        environment = {
            f"INPUT_{key}": given.pop(key, str(spec.get("default", "")))
            for key, spec in ((name.upper().replace("-", "_"), s) for name, s in declared.items())
        }
        assert not given, "not an input of the action"
        output, arguments = self.temp / "output", self.temp / "arguments"
        for path in (output, arguments):
            path.unlink(missing_ok=True)
        result = subprocess.run(
            [str(ROOT / "action" / "run.sh")],
            env={
                **os.environ,
                **environment,
                "PATH": f"{self.temp / 'bin'}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(self.temp),
                "GITHUB_WORKSPACE": str(self.workspace),
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(self.temp / "summary.md"),
            },
            capture_output=True,
            text=True,
            check=False,
        )
        lines = output.read_text().splitlines() if output.exists() else []
        return Run(
            code=result.returncode,
            outputs=dict(line.split("=", 1) for line in lines),
            log=result.stdout + result.stderr,
            arguments=arguments.read_text().splitlines() if arguments.exists() else [],
        )


@pytest.fixture
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def three_days() -> list[Snapshot]:
    """SSH is opened to the internet on a day when security groups could not be read."""
    closed = security_group("sg-1", [tcp(22, "10.0.0.0/8")])
    opened = security_group("sg-1", [tcp(22, "10.0.0.0/8"), tcp(22, "0.0.0.0/0")])
    unreadable = {("ec2/security-group", "us-east-1"): Status.FAILED}
    return [
        snapshot(closed, captured_at=NOW - timedelta(days=2)),
        snapshot(broken=unreadable, captured_at=NOW - timedelta(days=1)),
        snapshot(opened, captured_at=NOW),
    ]


def run_scheduled(runner: Runner, days: list[Snapshot]) -> list[tuple[int, str, str]]:
    """The chain that examples/scheduled-audit.yml makes: each run is compared with the last
    snapshot that was kept."""
    workflow = yaml.safe_load((ROOT / "examples" / "scheduled-audit.yml").read_text())
    steps = workflow["jobs"]["audit"]["steps"]
    keep = next(s for s in steps if "cp " in s.get("run", ""))
    save = next(s for s in steps if "cache/save" in s.get("uses", ""))
    assert keep["if"] == save["if"] == "always() && steps.audit.outputs.next-baseline == 'true'"

    outcomes = []
    for number, day in enumerate(days, 1):
        snapshots.write(day, runner.workspace / "today.json")
        run = runner.run(snapshot="today.json", baseline="aws-audit-baseline/snapshot.json")
        outcomes.append((run.code, run.outputs["complete"], run.outputs["next-baseline"]))
        shutil.copy(runner.workspace / "aws-audit" / "report.md", runner.temp / f"day-{number}.md")
        if run.outputs["next-baseline"] == "true":
            subprocess.run(["bash", "-ec", keep["run"]], cwd=runner.workspace, check=True)
    return outcomes


def test_a_change_made_during_an_incomplete_run_is_reported_by_the_next_one(runner):
    assert run_scheduled(runner, three_days()) == [
        (0, "true", "true"),
        (3, "false", "false"),
        (1, "true", "true"),
    ]
    assert "Changed ingress" in (runner.temp / "day-3.md").read_text()


def test_one_setting_that_can_never_be_read_does_not_stop_change_reports(runner):
    locked = resource("s3/bucket", "locked", unknown=("public_access_block",))
    private, public = (
        resource(
            "rds/db-instance",
            "main",
            config={"publicly_accessible": value, "security_groups": []},
            observed={"state": "available"},
        )
        for value in (False, True)
    )
    days = [
        snapshot(locked, database, captured_at=NOW - timedelta(days=age))
        for age, database in ((3, private), (2, public), (1, public))
    ]
    assert run_scheduled(runner, days) == [
        (3, "false", "true"),
        (1, "false", "true"),
        (3, "false", "true"),
    ]
    first, second, third = ((runner.temp / f"day-{n}.md").read_text() for n in (1, 2, 3))
    assert "there was no baseline to compare with" in first
    assert "Changed publicly\\_accessible" in second
    assert "No meaningful changes" in third


@pytest.mark.parametrize(
    "regions", ["us-east-1 eu-west-1 ap-south-1", "us-east-1\neu-west-1\n  ap-south-1\n"]
)
def test_every_region_is_passed_on_however_they_are_separated(runner, regions):
    run = runner.run(regions=regions)
    named = [run.arguments[n + 1] for n, a in enumerate(run.arguments) if a == "--region"]
    assert named == ["us-east-1", "eu-west-1", "ap-south-1"]


@pytest.mark.parametrize("name", ["baseline", "snapshot"])
@pytest.mark.parametrize("path", ["aws-audit/snapshot.json", "./aws-audit//snapshot.json"])
def test_an_input_that_the_run_would_overwrite_is_refused_and_kept(runner, name, path):
    kept = runner.workspace / "aws-audit" / "snapshot.json"
    snapshots.write(three_days()[0], kept)
    before = kept.read_text()
    run = runner.run(**{"snapshot": "", name: path})
    assert (run.code, run.arguments) == (2, [])
    assert f"::error::{path} is where this run writes" in run.log
    assert kept.read_text() == before


def test_a_report_from_an_earlier_step_is_not_taken_for_this_run(runner):
    old = runner.workspace / "aws-audit" / "report.json"
    old.parent.mkdir(exist_ok=True)
    old.write_text('{"outcome": "passed", "complete": true}')
    run = runner.run(snapshot="not-there.json")
    assert (run.code, run.outputs) == (
        2,
        {"outcome": "", "complete": "false", "next-baseline": "false", "exit-code": "2"},
    )


@pytest.mark.parametrize("folder", ["/srv/out", "../out", ""])
def test_reports_stay_inside_the_workspace(runner, folder):
    run = runner.run(output_dir=folder)
    assert (run.code, run.arguments) == (2, [])
