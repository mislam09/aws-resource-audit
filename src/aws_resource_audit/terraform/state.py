"""Reads managed resources out of Terraform or OpenTofu state.

Two formats are accepted: the output of ``terraform show -json`` and the raw version 4 state
file. A state file holds secrets, so nothing here puts a value into an error message.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aws_resource_audit.errors import AuditError


@dataclass(frozen=True)
class StateResource:
    address: str
    type: str
    values: dict[str, Any]
    # Top-level attributes that hold something sensitive at any depth.
    sensitive: frozenset[str]


def read_state(path: Path) -> list[StateResource]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise AuditError(f"cannot read Terraform state {path}: {error}") from None
    try:
        body = json.loads(text)
    except json.JSONDecodeError as error:
        raise AuditError(f"{path} is not valid JSON (line {error.lineno})") from None
    try:
        return list(_resources(body, path))
    except (KeyError, TypeError, AttributeError) as error:
        raise AuditError(f"{path} is damaged: unexpected {type(error).__name__}") from None


def _resources(body: Any, path: Path) -> Iterator[StateResource]:
    if not isinstance(body, dict):
        raise AuditError(f"{path} is not a Terraform state")
    if "encrypted_data" in body:
        raise AuditError(f"{path} is encrypted. Export it with: tofu show -json > state.json")
    if "planned_values" in body:
        raise AuditError(
            f"{path} is a plan, not a state. Export the state with: "
            "terraform show -json > state.json"
        )
    if "format_version" in body:
        # An empty state has no "values" at all.
        root = body.get("values", {}).get("root_module", {})
        yield from _from_module(root)
    elif body.get("version") == 4:
        yield from _from_v4(body)
    elif "version" in body:
        raise AuditError(
            f"{path} is state version {body['version']}; versions before 4 come from "
            "Terraform 0.11. Export it with: terraform show -json > state.json"
        )
    else:
        raise AuditError(f"{path} is not a Terraform state")


def _from_module(module: dict[str, Any]) -> Iterator[StateResource]:
    for item in module.get("resources", []):
        # A deposed object is waiting to be destroyed, so it is not expected to exist.
        if item["mode"] != "managed" or item.get("deposed_key"):
            continue
        marks = item.get("sensitive_values") or {}
        yield StateResource(
            address=item["address"],
            type=item["type"],
            values=item.get("values") or {},
            sensitive=frozenset(k for k, mark in marks.items() if _marked(mark)),
        )
    for child in module.get("child_modules", []):
        yield from _from_module(child)


def _marked(mark: Any) -> bool:
    """``show -json`` mirrors the value's shape, with ``true`` wherever a part is sensitive."""
    if isinstance(mark, dict):
        return any(_marked(v) for v in mark.values())
    if isinstance(mark, list):
        return any(_marked(v) for v in mark)
    return mark is True


def _from_v4(body: dict[str, Any]) -> Iterator[StateResource]:
    for item in body.get("resources", []):
        if item["mode"] != "managed":
            continue
        base = f"{item['type']}.{item['name']}"
        if item.get("module"):
            base = f"{item['module']}.{base}"
        for instance in item["instances"]:
            if instance.get("deposed"):
                continue
            key = instance.get("index_key")
            yield StateResource(
                address=base if key is None else f"{base}[{json.dumps(key)}]",
                type=item["type"],
                values=instance.get("attributes") or {},
                sensitive=frozenset(_sensitive_roots(instance.get("sensitive_attributes"))),
            )


def _sensitive_roots(paths: Any) -> Iterator[str]:
    """Each path is a list of steps; the first step names the top-level attribute."""
    for path in paths or []:
        if path and path[0].get("type") == "get_attr":
            yield path[0]["value"]
