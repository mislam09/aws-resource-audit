"""Self-contained HTML report. It loads nothing from the network."""

from __future__ import annotations

import base64
import hashlib
from importlib.resources import files

from jinja2 import Environment, StrictUndefined

from aws_resource_audit.audit import Outcome, Report
from aws_resource_audit.model import Severity
from aws_resource_audit.report.view import build_view

_OUTCOMES = {
    Outcome.PASSED: ("Passed", "passed"),
    Outcome.THRESHOLD_REACHED: ("Failed", "failed"),
    Outcome.INCOMPLETE: ("Incomplete", "incomplete"),
}


def _source(name: str) -> str:
    return files(__package__).joinpath(name).read_text(encoding="utf-8")


def _csp_hash(script: str) -> str:
    return base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()


def render_html(report: Report) -> str:
    # Every value is escaped by the template engine, so a tag cannot inject markup. The content
    # security policy also refuses any script except the filter below, by its hash.
    environment = Environment(
        autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True
    )
    script = _source("filter.js")
    word, style = _OUTCOMES[report.outcome]
    return environment.from_string(_source("template.html")).render(
        view=build_view(report),
        severities=list(reversed(Severity)),
        outcome=word,
        outcome_class=style,
        css=_source("style.css"),
        script=script,
        script_hash=_csp_hash(script),
    )
