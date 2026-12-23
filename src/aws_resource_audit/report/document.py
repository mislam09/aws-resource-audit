"""The machine-readable report."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import date, datetime
from decimal import Decimal
from enum import IntEnum
from typing import Any

from aws_resource_audit import __version__
from aws_resource_audit.analysis.findings import Finding
from aws_resource_audit.audit import Item, Report
from aws_resource_audit.model import Severity
from aws_resource_audit.normalise import timestamp

SCHEMA_VERSION = 1


def _plain(value: Any) -> Any:
    if isinstance(value, Severity):
        return value.label
    if isinstance(value, IntEnum):
        return value.name.lower()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        return timestamp(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    return value


def _item(item: Item) -> dict[str, Any]:
    body = asdict(item)
    if isinstance(item, Finding) and item.monthly_cost is None:
        del body["monthly_cost"], body["cost_is_maximum"]
    for detail in body.get("details", []):
        rating = detail.pop("rating")
        detail["severity"], detail["note"] = rating["severity"], rating["note"]
    return body


def render_json(report: Report) -> str:
    snapshot, comparison, drift = report.snapshot, report.comparison, report.drift
    body = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "account_id": snapshot.account_id,
        "captured_at": snapshot.captured_at,
        "regions": snapshot.regions,
        "resource_count": len(snapshot.resources),
        "outcome": report.outcome,
        "exit_code": int(report.outcome),
        "complete": report.complete,
        "next_baseline": report.next_baseline,
        "fail_on": report.config.fail_on.label if report.config.fail_on is not None else None,
        "currency": report.config.prices.currency if report.config.prices else None,
        "counts": {s.label: report.count(s) for s in reversed(Severity)},
        "gaps": [asdict(c) for c in snapshot.gaps],
        "not_evaluated": [asdict(n) for n in report.not_evaluated],
        "findings": None if report.findings is None else [_item(f) for f in report.findings],
        "changes": None
        if comparison is None
        else {
            "baseline_captured_at": comparison.before,
            "baseline_complete": report.baseline_complete,
            "items": [_item(c) for c in comparison.changes],
            "churn": [asdict(c) for c in comparison.churn],
        },
        "drift": None
        if drift is None
        else {
            "expected": drift.expected,
            "in_sync": drift.in_sync,
            "unsupported_types": drift.unsupported,
            "items": [_item(i) for i in drift.items],
        },
        "suppressed": [
            {"reason": s.reason, "expires": s.expires, "item": _item(s.item)}
            for s in report.suppressed
        ],
        "notes": report.notes,
    }
    return json.dumps(_plain(body), indent=2, ensure_ascii=False) + "\n"
