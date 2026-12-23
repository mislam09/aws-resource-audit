"""Plain-text report for a terminal."""

from __future__ import annotations

import textwrap

from aws_resource_audit.audit import Outcome, Report
from aws_resource_audit.model import Severity
from aws_resource_audit.report.view import Entry, Section, Unread, build_view, printable

_RED, _YELLOW, _BLUE, _DIM, _BOLD = "31;1", "33", "36", "2", "1"
_COLOURS = {
    Severity.HIGH: _RED,
    Severity.MEDIUM: _YELLOW,
    Severity.LOW: _BLUE,
    Severity.INFO: _DIM,
}
_OUTCOMES = {
    Outcome.PASSED: ("PASSED", "32;1"),
    Outcome.THRESHOLD_REACHED: ("FAILED", _RED),
    Outcome.INCOMPLETE: ("INCOMPLETE", _YELLOW),
}


class _Writer:
    def __init__(self, colour: bool, width: int):
        self._colour = colour
        self._width = max(60, min(width, 110))
        self.lines: list[str] = []

    def paint(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self._colour else text

    def add(self, text: str = "") -> None:
        self.lines.append(text)

    def wrap(self, text: str, indent: str, hanging: str) -> None:
        self.lines += textwrap.wrap(
            printable(text),
            self._width,
            initial_indent=indent,
            subsequent_indent=hanging,
            break_long_words=False,
            break_on_hyphens=False,
        )


def _entry(out: _Writer, entry: Entry, show_next_step: bool) -> None:
    label = out.paint(f"{entry.severity.label.upper():<6}", _COLOURS[entry.severity])
    where = "" if entry.subject.region == "unknown" else f"  {entry.subject.region}"
    name = out.paint(printable(entry.address or entry.subject.label), _BOLD)
    out.add(f"  {label}  {name}  {entry.subject.type}{where}")
    extra = [entry.rule]
    if entry.confidence:
        extra.append(f"{entry.confidence} confidence")
    if entry.cost:
        extra.append(entry.cost)
    out.add(f"          {entry.title}  {out.paint('[' + ', '.join(extra) + ']', _DIM)}")
    if entry.address:
        out.wrap(entry.subject.label, " " * 10, " " * 10)
    for point in entry.points:
        out.wrap(point, " " * 10 + "- ", " " * 12)
    if entry.next_step and show_next_step:
        out.wrap(f"Next: {entry.next_step}", " " * 10, " " * 16)


def _counts(section: Section) -> str:
    found = [(s, section.count(s)) for s in reversed(Severity)]
    return ", ".join(f"{n} {s.label}" for s, n in found if n)


def _tag_table(out: _Writer, section: Section) -> None:
    """Tag findings are numerous and alike, so each gets one line."""
    for entry in section.entries:
        out.add(
            f"  {out.paint(printable(entry.subject.label), _BOLD)}  "
            f"{entry.subject.type}  {entry.subject.region}"
        )
        out.wrap("; ".join(entry.points), " " * 10, " " * 10)


def _unread(out: _Writer, items: tuple[Unread, ...]) -> None:
    for item in items:
        out.wrap(f"{item.what}: {item.why} [{', '.join(item.regions)}]", "  - ", "    ")


def render_terminal(report: Report, colour: bool = False, width: int = 100) -> str:
    view = build_view(report)
    out = _Writer(colour, width)
    word, code = _OUTCOMES[view.outcome]
    out.add(out.paint("AWS Resource Audit", _BOLD) + f"  account {view.account_id}")
    out.add(f"{view.captured_at}  {view.resource_count} resources in {', '.join(view.regions)}")
    out.add()
    out.add(f"{out.paint(word, code)}  {view.headline}")

    if view.gaps:
        out.add()
        out.add(out.paint("Could not read", _BOLD))
        _unread(out, view.gaps)
    for section in view.sections:
        out.add()
        counts = f"  {_counts(section)}" if section.entries else ""
        out.add(out.paint(section.title, _BOLD) + counts)
        for line in section.summary:
            out.wrap(line, "  ", "  ")
        if not section.entries:
            out.add(f"  {section.empty}")
        elif section.key == "tags":
            _tag_table(out, section)
        else:
            # A run of findings with the same advice prints it once, after the last of them.
            following = [*(e.next_step for e in section.entries[1:]), ""]
            for entry, next_step in zip(section.entries, following, strict=True):
                _entry(out, entry, show_next_step=entry.next_step != next_step)
        for line in section.footnotes:
            out.wrap(line, "  ", "  ")
    if view.not_evaluated:
        out.add()
        out.add(out.paint("Not checked", _BOLD))
        _unread(out, view.not_evaluated)
    if view.suppressed:
        out.add()
        out.add(out.paint("Suppressed", _BOLD))
        for item in view.suppressed:
            out.wrap(
                f"{item.entry.rule} on {item.entry.subject.label}: {item.reason} "
                f"(expires: {item.expires})",
                "  - ",
                "    ",
            )
    if view.notes:
        out.add()
        out.add(out.paint("Notes", _BOLD))
        for note in view.notes:
            out.wrap(note, "  - ", "    ")
    return "\n".join(out.lines) + "\n"
