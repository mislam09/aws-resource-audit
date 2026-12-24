from __future__ import annotations

import json
import re
from dataclasses import replace
from datetime import date, timedelta
from decimal import Decimal
from html.parser import HTMLParser
from pathlib import Path

import pytest
from builders import NOW, resource, security_group, snapshot, tcp

from aws_resource_audit.audit import Outcome, Report, build_report
from aws_resource_audit.cli import main
from aws_resource_audit.config import Config, Prices, Suppression
from aws_resource_audit.model import Coverage, Gap, Severity, Status
from aws_resource_audit.report.document import render_json
from aws_resource_audit.report.html import render_html
from aws_resource_audit.report.markdown import render_markdown
from aws_resource_audit.report.terminal import render_terminal
from aws_resource_audit.report.view import build_view
from aws_resource_audit.terraform.state import StateResource

ROOT = Path(__file__).parent.parent
TODAY = NOW.date()
HOSTILE = "<script>alert(1)</script>|[x](http://evil.example)`\n# heading \x1b[2J\u202e"


def volume(name: str = "data", id_: str = "vol-1"):
    return resource(
        "ec2/volume",
        id_,
        config={"size_gib": 10, "volume_type": "gp3"},
        observed={"state": "available", "created_at": "2026-01-01T00:00:00Z", "attached_to": []},
        tags={"Name": name},
        name=name,
    )


def report(*resources, config: Config | None = None, **kwargs) -> Report:
    return build_report(snapshot(*resources, **kwargs), config or Config(), TODAY)


BROKEN = {("ec2/volume", "us-east-1"): Status.FAILED}


# --- Outcome


def test_nothing_found_and_could_not_look_have_different_outcomes():
    clean, blind = report(), report(broken=BROKEN)
    assert (clean.outcome, blind.outcome) == (Outcome.PASSED, Outcome.INCOMPLETE)
    for render in (render_terminal, render_markdown, render_html):
        assert "could not be read" not in render(clean)
        assert "could not be read" in render(blind)
        assert "ec2/volume" in render(blind)


@pytest.mark.parametrize(
    ("fail_on", "outcome"),
    [
        (Severity.HIGH, Outcome.PASSED),
        (Severity.MEDIUM, Outcome.THRESHOLD_REACHED),
        (None, Outcome.PASSED),
    ],
)
def test_threshold_decides_the_outcome(fail_on, outcome):
    assert report(volume(), config=Config(fail_on=fail_on)).outcome is outcome


@pytest.mark.parametrize(
    ("fail_on", "found", "empty"),
    [
        (Severity.INFO, "2 items at or above info severity", "Nothing at or above info severity"),
        (Severity.HIGH, "Nothing at or above high severity", "Nothing at or above high severity"),
        (None, "No failure threshold set", "No failure threshold set"),
    ],
)
def test_the_first_line_names_the_threshold(fail_on, found, empty):
    config = Config(fail_on=fail_on)
    assert build_view(report(volume(), volume(id_="vol-2"), config=config)).headline == found
    assert build_view(report(config=config)).headline == empty


def test_reaching_the_threshold_outranks_being_incomplete():
    gap = {("rds/db-instance", "us-east-1"): Status.FAILED}
    result = report(volume(), config=Config(fail_on=Severity.MEDIUM), broken=gap)
    assert result.outcome is Outcome.THRESHOLD_REACHED
    assert "could not be read" in render_terminal(result)


def test_a_reply_that_is_not_from_aws_is_explained():
    gap = Gap("DescribeVolumes", "unexpected-reply", "UnexpectedReply", "the reply is not from AWS")
    entry = Coverage("ec2/volume", "us-east-1", Status.FAILED, (gap,))
    result = build_report(replace(snapshot(), coverage=(entry,)), Config(), TODAY)
    assert "ec2/volume: unexpected-reply: the reply is not from AWS" in render_terminal(result)


def test_a_gap_in_the_baseline_is_not_a_pass():
    """A change to what the baseline lacks cannot be seen, so "no changes" is not an answer."""
    before = snapshot(broken=BROKEN, captured_at=NOW - timedelta(days=1))
    result = build_report(snapshot(), Config(), TODAY, before)
    assert result.outcome is Outcome.INCOMPLETE
    for render in (render_terminal, render_markdown, render_html):
        assert "art of the baseline could not be read" in render(result)
    body = json.loads(render_json(result))
    # This run read everything, so its snapshot is a good baseline for the next one.
    assert (body["complete"], body["changes"]["baseline_complete"]) == (True, False)


def test_a_gap_in_the_baseline_outside_this_audit_does_not_matter():
    before = snapshot(broken=BROKEN, captured_at=NOW - timedelta(days=1))
    after = snapshot(types=("ec2/instance",))
    assert build_report(after, Config(), TODAY, before).outcome is Outcome.PASSED


def test_a_baseline_that_holds_more_than_the_snapshot_is_to_be_kept():
    before = snapshot(volume(), captured_at=NOW - timedelta(days=1))
    result = build_report(snapshot(broken=BROKEN), Config(), TODAY, before)
    assert json.loads(render_json(result))["next_baseline"] is False
    for render in (render_terminal, render_markdown, render_html):
        assert "Keep the current baseline for the next audit" in render(result)


def test_a_report_without_a_baseline_says_that_changes_were_not_checked():
    result = report()
    assert json.loads(render_json(result))["next_baseline"] is True
    for render in (render_terminal, render_markdown, render_html):
        assert "there was no baseline to compare with" in render(result)


def test_an_analysis_that_was_not_run_is_absent_rather_than_empty():
    body = json.loads(render_json(report()))
    assert body["findings"] == []
    assert body["drift"] is None
    assert "Terraform" not in render_markdown(report())


def test_rules_and_sensitive_values_read_as_sentences():
    before = snapshot(security_group("sg-1"), captured_at=NOW - timedelta(days=1))
    after = snapshot(
        security_group("sg-1", [tcp(22, "0.0.0.0/0")]),
        security_group("sg-2", [tcp(3389, "::/0")]),
    )
    group = {"id": "sg-1", "arn": after.resources[0].arn, "ingress": []}
    state = [StateResource("aws_security_group.a", "aws_security_group", group, frozenset())]
    hidden = replace(state[0], sensitive=frozenset({"ingress"}))
    text = render_terminal(build_report(after, Config(), TODAY, before, state))
    assert "ingress: added tcp 22 from 0.0.0.0/0 (open to the internet)" in text
    assert "ingress: tcp 3389 from ::/0 (open to the internet)" in text
    assert "ingress: only deployed: tcp 22 from 0.0.0.0/0" in text
    text = render_terminal(build_report(after, Config(), TODAY, before, [hidden]))
    assert "only deployed: (sensitive); only in Terraform: (sensitive)" in text


def test_snapshot_cost_is_given_as_a_limit():
    """AWS bills a snapshot for the blocks it stores and reports only the size of its volume."""
    old = resource(
        "ec2/snapshot",
        "snap-1",
        config={"volume_id": "vol-9", "volume_size_gib": 1000, "description": ""},
        observed={"created_at": "2025-01-01T00:00:00Z"},
        tags={"Owner": "a"},
    )
    prices = Prices(volume_gib_month={"gp3": Decimal("0.08")}, snapshot_gib_month=Decimal("0.05"))
    result = report(old, volume(), config=Config(prices=prices))
    text = " ".join(render_terminal(result).split())
    assert "at most 50.00 USD/month" in text
    assert "0.80 USD a month, plus at most 50.00 USD a month for snapshots" in text
    costs = {
        f["subject"]["id"]: (f["monthly_cost"], f["cost_is_maximum"])
        for f in json.loads(render_json(result))["findings"]
        if "monthly_cost" in f
    }
    assert costs == {"snap-1": ("50.00", True), "vol-1": ("0.80", False)}

    only_snapshots = " ".join(render_terminal(report(old, config=Config(prices=prices))).split())
    assert "At the configured prices: at most 50.00 USD a month for snapshots" in only_snapshots


# --- Suppressions


def suppress(expires: date | None, resource_: str = "vol-1", rule: str = "volume-unattached"):
    entry = Suppression(rule, resource_, "restore test", expires)
    return report(volume(), config=Config(suppressions=(entry,), fail_on=Severity.MEDIUM))


@pytest.mark.parametrize("pattern", ["vol-1", "data", "arn:aws:ec2:*:volume/vol-1", "vol-*"])
def test_suppression_matches_id_name_or_arn(pattern):
    result = suppress(None, pattern)
    assert result.outcome is Outcome.PASSED
    assert [s.reason for s in result.suppressed] == ["restore test"]
    assert "restore test" in render_terminal(result)


def test_suppression_lasts_through_its_expiry_date_and_no_longer():
    assert suppress(TODAY).outcome is Outcome.PASSED
    expired = suppress(date(2026, 5, 31))
    assert expired.outcome is Outcome.THRESHOLD_REACHED
    assert "expired on 2026-05-31" in expired.notes[0]


def test_suppression_that_matches_nothing_is_pointed_out():
    assert "matched nothing" in suppress(None, "vol-9").notes[0]


def test_suppression_for_an_analysis_that_did_not_run_is_not_called_unused():
    assert suppress(None, "*", rule="drift-unmanaged").notes == []


def test_suppression_is_not_called_unused_when_its_resource_may_be_unread():
    entry = Suppression("volume-unattached", "vol-1", "x", None)
    assert report(config=Config(suppressions=(entry,)), broken=BROKEN).notes == []
    change = Suppression("resource-removed", "vol-1", "x", None)
    before = snapshot(broken=BROKEN, captured_at=NOW - timedelta(days=1))
    result = build_report(snapshot(), Config(suppressions=(change,)), TODAY, before)
    assert result.notes == []


# --- Hostile names. Anyone who can tag a resource controls this text.


class Page(HTMLParser):
    def __init__(self, text: str):
        super().__init__()
        self.tags: list[str] = []
        self.text = ""
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)

    def handle_data(self, data):
        self.text += data


def test_html_escapes_names():
    hostile, plain = Page(render_html(report(volume(HOSTILE)))), Page(render_html(report(volume())))
    assert hostile.tags == plain.tags
    assert "<script>alert(1)</script>" in hostile.text


def test_html_loads_nothing_and_allows_only_its_own_script():
    page = render_html(report(volume()))
    assert not re.search(r"""(src|href)=["'](?!#)""", page)
    assert "default-src 'none'" in page
    assert page.count("<script") == 1


def test_markdown_makes_names_inert():
    row = next(
        line for line in render_markdown(report(volume(HOSTILE))).splitlines() if "alert" in line
    )
    assert "<script" not in row
    assert "](http" not in row
    assert "http://" not in row
    assert "\x1b" not in row
    # Three cells: an unescaped pipe would add one.
    assert len(re.findall(r"(?<!\\)\|", row)) == 4


def test_terminal_does_not_emit_control_characters():
    text = render_terminal(report(volume(HOSTILE)))
    assert "\x1b" not in text
    assert "\u202e" not in text


def test_markdown_is_capped_for_the_job_summary():
    many = [volume(f"disk-{n}", f"vol-{n}") for n in range(3000)]
    text = render_markdown(report(*many))
    assert len(text.encode()) < 1024 * 1024
    assert "2950 more in the HTML and JSON reports" in text


@pytest.mark.parametrize("name", ["report.html", "report.md", "report.txt"])
def test_the_published_sample_is_what_the_tool_prints(name, tmp_path, capsys, monkeypatch):
    """Regenerate it with the command in docs/sample-report/README.md."""
    monkeypatch.setenv("COLUMNS", "100")
    recorded = ROOT / "demo" / "captured"
    main(
        [
            "audit",
            f"--config={ROOT / 'demo' / 'audit.yml'}",
            f"--snapshot={recorded / 'current.json'}",
            f"--baseline={recorded / 'baseline.json'}",
            f"--terraform-state={recorded / 'terraform.tfstate'}",
            f"--output-dir={tmp_path}",
        ]
    )
    (tmp_path / "report.txt").write_text(capsys.readouterr().out)
    assert (ROOT / "docs" / "sample-report" / name).read_text() == (tmp_path / name).read_text()
