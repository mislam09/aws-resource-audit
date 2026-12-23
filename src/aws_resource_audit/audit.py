"""Combines the analyses into one report and decides its outcome."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import IntEnum

from aws_resource_audit.analysis.findings import (
    Finding,
    NotEvaluated,
    Suppressed,
    apply_suppressions,
)
from aws_resource_audit.analysis.rules import analyse
from aws_resource_audit.compare.changes import Change, Comparison, compare
from aws_resource_audit.config import Config
from aws_resource_audit.model import Severity, Snapshot
from aws_resource_audit.terraform.drift import Drift, DriftItem, detect
from aws_resource_audit.terraform.state import StateResource


class Outcome(IntEnum):
    """The values are the process exit codes. 2 and 4 are errors that produce no report."""

    PASSED = 0
    THRESHOLD_REACHED = 1
    INCOMPLETE = 3


type Item = Finding | Change | DriftItem


@dataclass
class Report:
    snapshot: Snapshot
    config: Config
    # None means the analysis was not asked for, which is not the same as finding nothing.
    findings: list[Finding] | None = None
    comparison: Comparison | None = None
    drift: Drift | None = None
    suppressed: list[Suppressed[Item]] = field(default_factory=list)
    not_evaluated: list[NotEvaluated] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def items(self) -> list[Item]:
        return [
            *(self.findings or []),
            *(self.comparison.changes if self.comparison else []),
            *(self.drift.items if self.drift else []),
        ]

    @property
    def over_threshold(self) -> list[Item]:
        limit = self.config.fail_on
        return [] if limit is None else [i for i in self.items if i.severity >= limit]

    @property
    def complete(self) -> bool:
        """Whether this snapshot holds everything the audit set out to read."""
        return not self.snapshot.gaps

    @property
    def baseline_complete(self) -> bool:
        return self.comparison is None or not self.comparison.baseline_gaps

    @property
    def next_baseline(self) -> bool:
        """Whether the next audit should be compared with this snapshot, not with the baseline."""
        return self.comparison is None or not self.comparison.keep_baseline

    @property
    def outcome(self) -> Outcome:
        if self.over_threshold:
            return Outcome.THRESHOLD_REACHED
        answered = self.complete and self.baseline_complete
        return Outcome.PASSED if answered else Outcome.INCOMPLETE

    def count(self, severity: Severity) -> int:
        return sum(1 for i in self.items if i.severity is severity)


def build_report(
    snapshot: Snapshot,
    config: Config,
    today: date,
    baseline: Snapshot | None = None,
    state: Sequence[StateResource] | None = None,
    findings: bool = True,
) -> Report:
    report = Report(snapshot, config)
    used: set[int] = set()

    def keep[T: (Finding, Change, DriftItem)](items: list[T]) -> list[T]:
        split = apply_suppressions(items, config.suppressions, today, used)
        report.suppressed.extend(split.suppressed)
        return split.active

    if findings:
        analysis = analyse(snapshot, config, baseline)
        report.findings = keep(analysis.findings)
        report.not_evaluated.extend(analysis.not_evaluated)
    if baseline is not None:
        report.comparison = compare(baseline, snapshot)
        report.comparison.changes = keep(report.comparison.changes)
        report.not_evaluated.extend(report.comparison.not_compared)
    else:
        report.not_evaluated.extend(
            NotEvaluated("changes", region, "there was no baseline to compare with")
            for region in snapshot.regions
        )
    if state is not None:
        report.drift = detect(list(state), snapshot)
        report.drift.items = keep(report.drift.items)
        report.not_evaluated.extend(report.drift.not_compared)
    report.notes = _suppression_notes(report, today, used)
    if not report.next_baseline:
        report.notes.append(
            "Keep the current baseline for the next audit. This one could not read something that "
            "may have changed since"
        )
    return report


def _suppression_notes(report: Report, today: date, used: set[int]) -> list[str]:
    notes = []
    for index, entry in enumerate(report.config.suppressions):
        name = f"{entry.rule} on {entry.resource}"
        if index in used and entry.expires and entry.expires < today:
            notes.append(f"The suppression for {name} expired on {entry.expires} ({entry.reason})")
        elif index not in used and _could_have_matched(report, entry.rule):
            notes.append(f"The suppression for {name} matched nothing and can be removed")
    return notes


def _could_have_matched(report: Report, rule: str) -> bool:
    """False when the analysis was not run, or when what the rule covers may be unread."""
    if not report.complete or not report.baseline_complete:
        return False
    if rule.startswith("resource-"):
        return report.comparison is not None
    if rule.startswith("drift-"):
        return report.drift is not None
    if "*" in rule:
        return None not in (report.findings, report.comparison, report.drift)
    return report.findings is not None
