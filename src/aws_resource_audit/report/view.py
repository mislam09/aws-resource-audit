"""Turns a report into text a person can read. The terminal, Markdown and HTML outputs share it."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from aws_resource_audit.analysis.findings import Finding, Subject
from aws_resource_audit.audit import Item, Outcome, Report
from aws_resource_audit.compare.changes import NEXT_STEP, Change, Churn
from aws_resource_audit.compare.difference import Difference
from aws_resource_audit.model import Severity
from aws_resource_audit.normalise import rule_text


@dataclass(frozen=True)
class Entry:
    severity: Severity
    rule: str
    subject: Subject
    title: str
    points: tuple[str, ...] = ()
    next_step: str = ""
    confidence: str = ""
    address: str = ""
    cost: str = ""


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    entries: tuple[Entry, ...]
    # Shown in place of entries, and only when the answer really is "none".
    empty: str
    summary: tuple[str, ...] = ()
    footnotes: tuple[str, ...] = ()

    def count(self, severity: Severity) -> int:
        return sum(1 for e in self.entries if e.severity is severity)


@dataclass(frozen=True)
class Unread:
    """One thing that was not read or not checked, and where."""

    what: str
    why: str
    regions: tuple[str, ...]


@dataclass(frozen=True)
class SuppressedEntry:
    entry: Entry
    reason: str
    expires: str


@dataclass(frozen=True)
class View:
    account_id: str
    captured_at: str
    regions: tuple[str, ...]
    resource_count: int
    headline: str
    outcome: Outcome
    sections: tuple[Section, ...]
    gaps: tuple[Unread, ...]
    not_evaluated: tuple[Unread, ...]
    suppressed: tuple[SuppressedEntry, ...]
    notes: tuple[str, ...]


def printable(text: str) -> str:
    """Escape control characters. A tag is user input and could otherwise drive the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _items(count: int, noun: str = "item") -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _value(value: Any) -> str:
    if value is None or value == "":
        return "not set"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ", ".join(_value(v) for v in value)
    if isinstance(value, dict):
        if value.keys() == {"destination", "target"}:
            return f"{value['destination']} to {value['target']}"
        return json.dumps(value, sort_keys=True)
    return str(value)


def _setting(path: str, value: Any) -> str:
    # Each security group rule is a difference of its own.
    if path in ("ingress", "egress") and isinstance(value, dict):
        return rule_text(value, path)
    return _value(value)


def _difference(item: Difference, gained: str, lost: str, arrow: str) -> str:
    before, after = item.before, item.after
    one_of_many = isinstance(before or after, list) or item.path in ("ingress", "egress")
    if one_of_many:
        parts = []
        if after is not None:
            parts.append(f"{gained} {_setting(item.path, after)}")
        if before is not None:
            parts.append(f"{lost} {_setting(item.path, before)}")
        text = f"{item.path}: {'; '.join(parts)}"
    else:
        text = f"{item.path}: {arrow.format(_value(before), _value(after))}"
    return f"{text} ({item.rating.note})" if item.rating.note else text


def _entry(item: Item, currency: str) -> Entry:
    if isinstance(item, Finding):
        cost = ""
        if item.monthly_cost is not None:
            limit = "at most " if item.cost_is_maximum else ""
            cost = f"{limit}{item.monthly_cost} {currency}/month"
        return Entry(
            severity=item.severity,
            rule=item.rule,
            subject=item.subject,
            title=item.title,
            points=item.evidence,
            next_step=item.next_step,
            confidence=item.confidence,
            cost=cost,
        )
    if isinstance(item, Change):
        created = item.rule == "resource-added"
        points = tuple(
            f"{d.path}: {_setting(d.path, d.after)} ({d.rating.note})"
            if created
            else _difference(d, "added", "removed", "{} -> {}")
            for d in item.details
        )
        # The next step is the same for every change, so the section gives it once.
        return Entry(item.severity, item.rule, item.subject, item.title, points)
    return Entry(
        severity=item.severity,
        rule=item.rule,
        subject=item.subject,
        title=item.title,
        points=tuple(
            _difference(
                d, "only deployed:", "only in Terraform:", "Terraform has {}, deployed is {}"
            )
            for d in item.details
        ),
        next_step=item.next_step,
        address=item.address,
    )


def _churn(item: Churn) -> str:
    who = (
        "" if item.manager in ("aws-default", "aws-service", "instance") else f" in {item.manager}"
    )
    kind = {
        "aws-default": "AWS default ",
        "aws-service": "AWS-managed ",
        "instance": "instance-attached ",
    }.get(item.manager, "")
    return (
        f"{kind}{item.type}{who}, {item.region}: {item.before} before, {item.after} now "
        f"({item.added} added, {item.removed} removed)"
    )


def _cost_summary(findings: list[Finding], currency: str, priced: bool) -> tuple[str, ...]:
    if not priced or not findings:
        return ()
    exact, limits = (
        [f.monthly_cost for f in findings if f.monthly_cost and f.cost_is_maximum is limit]
        for limit in (False, True)
    )
    parts = []
    if exact or not limits:
        parts.append(f"{sum(exact, Decimal(0))} {currency} a month")
    if limits:
        parts.append(
            f"at most {sum(limits, Decimal(0))} {currency} a month for snapshots, which are "
            "billed for the data they hold"
        )
    text = f"At the configured prices: {', plus '.join(parts)}"
    missing = sum(1 for f in findings if f.monthly_cost is None)
    return (
        f"{text}, leaving out {_items(missing, 'finding')} with no price."
        if missing
        else f"{text}.",
    )


def _sections(report: Report) -> Iterable[Section]:
    prices = report.config.prices
    currency = prices.currency if prices else ""

    def entries(items: Iterable[Item]) -> tuple[Entry, ...]:
        return tuple(_entry(i, currency) for i in items)

    if report.comparison is not None:
        since = f"{report.comparison.before:%Y-%m-%d %H:%M} UTC"
        churn = [_churn(c) for c in report.comparison.churn]
        yield Section(
            "changes",
            f"Changes since {since}",
            entries(report.comparison.changes),
            "No meaningful changes.",
            summary=(NEXT_STEP,) if report.comparison.changes else (),
            footnotes=tuple(f"Not counted as a change: {c}." for c in churn),
        )
    if report.drift is not None:
        drift = report.drift
        kinds = ", ".join(f"{name} ({n})" for name, n in drift.unsupported.items())
        yield Section(
            "drift",
            "Drift from Terraform",
            entries(drift.items),
            "No drift in the resources that were compared.",
            summary=(f"{drift.in_sync} of {drift.expected} supported resources match Terraform.",),
            footnotes=(f"In the state, but of a type that is not compared: {kinds}.",)
            if kinds
            else (),
        )
    if report.findings is not None:
        idle = [f for f in report.findings if f.category != "tagging"]
        yield Section(
            "unused",
            "Unused and orphaned resources",
            entries(idle),
            "None found in what was read.",
            summary=_cost_summary(idle, currency, prices is not None),
        )
        yield Section(
            "tags",
            "Tags",
            entries(f for f in report.findings if f.category == "tagging"),
            "Every resource that was read follows the tag policy.",
        )


def _group(items: Iterable[tuple[str, str, str]]) -> tuple[Unread, ...]:
    """Collapse the same problem in several regions into one line."""
    regions: dict[tuple[str, str], list[str]] = {}
    for what, why, region in items:
        found = regions.setdefault((what, why), [])
        if region not in found:
            found.append(region)
    return tuple(Unread(what, why, tuple(names)) for (what, why), names in regions.items())


def _gaps(report: Report) -> Iterable[tuple[str, str, str]]:
    for entry in report.snapshot.gaps:
        for gap in entry.gaps:
            what = f"{entry.type}: {gap.field} of {gap.resources}" if gap.field else entry.type
            if entry.status == "partial" and not gap.field:
                what += " (partly listed)"
            # AWS did not send these, so there is no error code that would mean anything.
            local = gap.reason in ("blocked", "unexpected-reply")
            why = gap.message if local else f"{gap.operation} returned {gap.code}"
            yield what, f"{gap.reason}: {why}", entry.region


def _headline(report: Report) -> str:
    over = len(report.over_threshold)
    limit = report.config.fail_on
    # Not "if limit": the lowest severity is 0.
    text = ""
    if over and limit is not None:
        text = f"{_items(over)} at or above {limit.label} severity"
    unread = [
        name
        for name, complete in (
            ("the account", report.complete),
            ("the baseline", report.baseline_complete),
        )
        if not complete
    ]
    if unread:
        missing = f"part of {' and of '.join(unread)} could not be read"
        return f"{text}, and {missing}" if text else missing.capitalize()
    if text:
        return text
    if limit is None:
        return "No failure threshold set"
    return f"Nothing at or above {limit.label} severity"


def build_view(report: Report) -> View:
    snapshot = report.snapshot
    prices = report.config.prices
    return View(
        account_id=snapshot.account_id,
        captured_at=f"{snapshot.captured_at:%Y-%m-%d %H:%M} UTC",
        regions=snapshot.regions,
        resource_count=len(snapshot.resources),
        headline=_headline(report),
        outcome=report.outcome,
        sections=tuple(_sections(report)),
        gaps=_group(_gaps(report)),
        not_evaluated=_group(
            (n.check, f"{n.subject.label}: {n.reason}" if n.subject else n.reason, n.region)
            for n in report.not_evaluated
        ),
        suppressed=tuple(
            SuppressedEntry(
                _entry(s.item, prices.currency if prices else ""),
                s.reason,
                str(s.expires) if s.expires else "never",
            )
            for s in report.suppressed
        ),
        notes=tuple(report.notes),
    )
