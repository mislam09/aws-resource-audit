"""Markdown report, sized for a GitHub job summary."""

from __future__ import annotations

import re

from aws_resource_audit.audit import Outcome, Report
from aws_resource_audit.model import Severity
from aws_resource_audit.report.view import Entry, Section, Unread, View, build_view, printable

_OUTCOMES = {
    Outcome.PASSED: "Passed",
    Outcome.THRESHOLD_REACHED: "Failed",
    Outcome.INCOMPLETE: "Incomplete",
}
# GitHub rejects a job summary over 1 MiB, and nobody reads one that long.
_ROWS_PER_SECTION = 50
_MARKUP = re.compile(r"([\\`*_{}\[\]()#+!|~>@-])")


def escape(text: str) -> str:
    """Make text inert. Names and tags are user input and could hold links, images or HTML."""
    flat = printable(" ".join(text.split()))
    inert = _MARKUP.sub(r"\\\1", flat).replace("&", "&amp;").replace("<", "&lt;")
    # GitHub turns bare addresses into links as well.
    return inert.replace("://", "&#58;//").replace("www.", "www&#46;")


def _row(cells: list[str]) -> str:
    return f"| {' | '.join(cells)} |"


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    return [_row(header), _row(["---"] * len(header)), *(_row(r) for r in rows)]


def _entry(entry: Entry) -> list[str]:
    resource = f"**{escape(entry.subject.label)}**<br>{escape(entry.subject.type)}"
    if entry.subject.region != "unknown":
        resource += f"<br>{escape(entry.subject.region)}"
    if entry.address:
        resource = f"**{escape(entry.address)}**<br>{resource}"
    extra = ", ".join(
        part
        for part in (
            escape(entry.rule),
            f"{entry.confidence} confidence" if entry.confidence else "",
            escape(entry.cost),
        )
        if part
    )
    detail = [f"**{escape(entry.title)}** ({extra})", *(escape(p) for p in entry.points)]
    if entry.next_step:
        detail.append(f"*Next:* {escape(entry.next_step)}")
    return [entry.severity.label, resource, "<br>".join(detail)]


def _section(section: Section) -> list[str]:
    lines = [f"## {escape(section.title)}", ""]
    for line in section.summary:
        lines += [escape(line), ""]
    if section.entries:
        shown = section.entries[:_ROWS_PER_SECTION]
        lines += _table(["Severity", "Resource", "Detail"], [_entry(e) for e in shown])
        hidden = len(section.entries) - len(shown)
        if hidden:
            lines += ["", f"{hidden} more in the HTML and JSON reports."]
    else:
        lines.append(section.empty)
    if section.footnotes:
        lines += ["", *(f"- {escape(r)}" for r in section.footnotes)]
    return [*lines, ""]


def _unread(items: tuple[Unread, ...]) -> list[str]:
    shown = [
        f"- **{escape(i.what)}**: {escape(i.why)} ({escape(', '.join(i.regions))})"
        for i in items[:_ROWS_PER_SECTION]
    ]
    hidden = len(items) - len(shown)
    return [*shown, *([f"- {hidden} more in the JSON report."] if hidden else []), ""]


def _summary(view: View) -> list[str]:
    severities = list(reversed(Severity))
    rows = [
        [escape(s.title), *(str(s.count(severity)) for severity in severities)]
        for s in view.sections
    ]
    return _table(["", *(s.label.capitalize() for s in severities)], rows)


def render_markdown(report: Report) -> str:
    view = build_view(report)
    lines = [
        "# AWS Resource Audit",
        "",
        f"**{_OUTCOMES[view.outcome]}.** {escape(view.headline)}.",
        "",
        f"Account {view.account_id}, {view.captured_at}, {view.resource_count} resources in "
        f"{', '.join(view.regions)}.",
        "",
        *_summary(view),
        "",
    ]
    if view.gaps:
        lines += ["## Could not read", "", *_unread(view.gaps)]
    for section in view.sections:
        lines += _section(section)
    if view.not_evaluated:
        lines += ["## Not checked", "", *_unread(view.not_evaluated)]
    if view.suppressed:
        lines += ["## Suppressed", ""]
        lines += _table(
            ["Rule", "Resource", "Reason", "Expires"],
            [
                [
                    escape(s.entry.rule),
                    escape(s.entry.subject.label),
                    escape(s.reason),
                    escape(s.expires),
                ]
                for s in view.suppressed
            ],
        )
        lines.append("")
    if view.notes:
        lines += ["## Notes", "", *(f"- {escape(n)}" for n in view.notes), ""]
    return "\n".join(lines)
