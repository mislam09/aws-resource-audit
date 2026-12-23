"""The inventory model shared by collection, analysis, comparison and reporting."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any

GLOBAL = "global"


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.strip().upper()]
        except KeyError:
            names = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {text!r}, expected one of: {names}") from None


@dataclass(frozen=True)
class Manager:
    """What owns a resource's lifecycle, when it is not a person or a Terraform state."""

    kind: str
    name: str

    # Kinds whose resources come and go by design.
    EPHEMERAL = frozenset(
        {
            "auto-scaling-group",
            "aws-backup",
            "aws-default",
            "aws-service",
            "instance",
            "kubernetes",
            "lifecycle-policy",
            "spot-fleet",
        }
    )

    @property
    def ephemeral(self) -> bool:
        return self.kind in self.EPHEMERAL

    def __str__(self) -> str:
        return f"{self.kind} {self.name}".strip()


@dataclass(frozen=True)
class Resource:
    """One deployed resource.

    ``config`` holds what someone chose, and is what snapshots and Terraform are compared on.
    ``observed`` holds what AWS reports about the running resource (state, attachments, ages).
    ``unknown`` names fields that could not be read, so nothing is concluded from their absence.
    """

    type: str
    id: str
    arn: str
    region: str
    name: str = ""
    tags: dict[str, str] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    observed: dict[str, Any] = field(default_factory=dict)
    managed_by: Manager | None = None
    unknown: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return self.name or self.id

    @property
    def owner_unread(self) -> bool:
        """Mostly it is the tags that say what manages a resource."""
        return self.managed_by is None and "tags" in self.unknown


class Status(StrEnum):
    COMPLETE = "complete"
    # Some resources were listed before the failure. Those exist; others may exist too.
    PARTIAL = "partial"
    FAILED = "failed"


@dataclass(frozen=True)
class Gap:
    """Something the audit tried to read and could not."""

    operation: str
    reason: str
    code: str
    message: str
    field: str = ""
    resources: int = 0


@dataclass(frozen=True)
class Coverage:
    """How well one resource type was read in one region."""

    type: str
    region: str
    status: Status
    gaps: tuple[Gap, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    account_id: str
    captured_at: datetime
    regions: tuple[str, ...]
    types: tuple[str, ...]
    coverage: tuple[Coverage, ...]
    resources: tuple[Resource, ...]
    tool_version: str = ""

    def of_type(self, *types: str) -> Iterable[Resource]:
        return (r for r in self.resources if r.type in types)

    def status_of(self, type_: str, region: str) -> Status | None:
        """Coverage of a type in a region, or None when it was not part of this audit."""
        if region not in self.regions:
            return None
        for entry in self.coverage:
            if entry.type == type_ and entry.region in (region, GLOBAL):
                return entry.status
        return None

    @property
    def gaps(self) -> list[Coverage]:
        return [c for c in self.coverage if c.gaps]
