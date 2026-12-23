"""Reads and writes snapshots: versioned JSON with a fixed order, so equal accounts give equal
files apart from ``captured_at``."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import Coverage, Gap, Manager, Resource, Snapshot, Status
from aws_resource_audit.normalise import timestamp

SCHEMA_VERSION = 1

# Settings added since version 0.1.0. A file without one does not say what it was, which is not
# the same as saying that it was empty.
_ADDED_SETTINGS = {"ec2/launch-template": ("snapshots",)}


def _resource_json(resource: Resource) -> dict[str, Any]:
    body = asdict(resource)
    body["managed_by"] = asdict(resource.managed_by) if resource.managed_by else None
    return body


def dumps(snapshot: Snapshot) -> str:
    body = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": snapshot.tool_version,
        "account_id": snapshot.account_id,
        "captured_at": timestamp(snapshot.captured_at),
        "regions": list(snapshot.regions),
        "types": list(snapshot.types),
        "coverage": [asdict(c) for c in snapshot.coverage],
        "resources": [_resource_json(r) for r in snapshot.resources],
    }
    return json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def loads(text: str, source: str = "snapshot") -> Snapshot:
    try:
        body = json.loads(text)
    except json.JSONDecodeError as error:
        raise AuditError(f"{source} is not valid JSON (line {error.lineno})") from None
    version = body.get("schema_version") if isinstance(body, dict) else None
    if not isinstance(version, int):
        raise AuditError(f"{source} is not a snapshot written by aws-resource-audit")
    if version != SCHEMA_VERSION:
        raise AuditError(
            f"{source} uses snapshot schema {version}, and this version reads schema "
            f"{SCHEMA_VERSION}. Take a new snapshot."
        )
    try:
        return Snapshot(
            account_id=body["account_id"],
            captured_at=datetime.fromisoformat(body["captured_at"]),
            regions=tuple(body["regions"]),
            types=tuple(body["types"]),
            coverage=tuple(
                Coverage(
                    type=c["type"],
                    region=c["region"],
                    status=Status(c["status"]),
                    gaps=tuple(Gap(**g) for g in c["gaps"]),
                )
                for c in body["coverage"]
            ),
            resources=tuple(_resource(r) for r in body["resources"]),
            tool_version=body.get("tool_version", ""),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise AuditError(f"{source} is damaged: {type(error).__name__} {error}") from error


def _resource(body: dict[str, Any]) -> Resource:
    manager = body["managed_by"]
    added = _ADDED_SETTINGS.get(body["type"], ())
    unrecorded = [name for name in added if name not in body["config"]]
    return Resource(
        **{
            **body,
            "managed_by": Manager(**manager) if manager else None,
            "unknown": (*body["unknown"], *unrecorded),
        }
    )


def read(path: Path) -> Snapshot:
    try:
        return loads(path.read_text(encoding="utf-8"), str(path))
    except OSError as error:
        raise AuditError(f"cannot read snapshot {path}: {error.strerror}") from error
    except UnicodeDecodeError as error:
        raise AuditError(f"{path} is not a text file") from error


def write(snapshot: Snapshot, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(snapshot), encoding="utf-8")
