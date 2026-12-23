"""What the audit concludes, and what it had to leave unanswered."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from enum import StrEnum
from typing import Protocol

from aws_resource_audit.config import Suppression
from aws_resource_audit.model import Resource, Severity


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Subject:
    """Identifies a resource in a report without carrying its whole configuration."""

    type: str
    id: str
    arn: str
    region: str
    name: str

    @classmethod
    def of(cls, resource: Resource) -> Subject:
        return cls(resource.type, resource.id, resource.arn, resource.region, resource.name)

    @property
    def label(self) -> str:
        """A readable name, with the ID when the name alone would not identify the resource."""
        short = self.id.rsplit("/", 1)[-1] if self.id.startswith("arn:") else self.id
        if not self.name or self.name in (self.id, short) or self.id.startswith("arn:"):
            return self.name or short
        return f"{self.name} ({self.id})"

    @property
    def identifiers(self) -> tuple[str, ...]:
        return (self.id, self.name, self.arn)


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    severity: Severity
    confidence: Confidence
    subject: Subject
    title: str
    evidence: tuple[str, ...]
    next_step: str
    monthly_cost: Decimal | None = None
    # AWS bills less than this if a snapshot holds less than its volume could.
    cost_is_maximum: bool = False


@dataclass(frozen=True)
class NotEvaluated:
    """A question the audit could not answer. Reported, so silence never reads as 'fine'."""

    check: str
    region: str
    reason: str
    subject: Subject | None = None


@dataclass
class Analysis:
    findings: list[Finding] = field(default_factory=list)
    not_evaluated: list[NotEvaluated] = field(default_factory=list)


class Suppressible(Protocol):
    @property
    def rule(self) -> str: ...
    @property
    def subject(self) -> Subject: ...


@dataclass(frozen=True)
class Suppressed[T]:
    item: T
    reason: str
    expires: date | None


@dataclass
class Sorted[T]:
    active: list[T]
    suppressed: list[Suppressed[T]]


def apply_suppressions[T: Suppressible](
    items: Iterable[T], suppressions: Sequence[Suppression], today: date, used: set[int]
) -> Sorted[T]:
    """Separate accepted items from open ones. An expired suppression no longer applies."""
    result: Sorted[T] = Sorted([], [])
    for item in items:
        for index, entry in enumerate(suppressions):
            if not entry.matches(item.rule, item.subject.identifiers):
                continue
            used.add(index)
            if entry.expires is None or entry.expires >= today:
                result.suppressed.append(Suppressed(item, entry.reason, entry.expires))
                break
        else:
            result.active.append(item)
    return result
