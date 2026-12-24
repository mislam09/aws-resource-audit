"""Compares what Terraform recorded with what is deployed."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from aws_resource_audit.analysis.findings import NotEvaluated, Subject
from aws_resource_audit.compare.changes import changed_fields, removal_severity
from aws_resource_audit.compare.difference import Difference, differences
from aws_resource_audit.model import Resource, Severity, Snapshot, Status
from aws_resource_audit.normalise import user_tags
from aws_resource_audit.terraform.mapping import COMPARED_TYPES, Expected, translate
from aws_resource_audit.terraform.state import StateResource

REDACTED = "(sensitive)"

# Their ID is a name, so it needs the region too. AWS assigns the other IDs and never repeats one.
_KNOWN_BY_NAME = {"lambda/function", "logs/log-group", "rds/db-instance", "s3/bucket"}


@dataclass(frozen=True)
class DriftItem:
    rule: str
    severity: Severity
    subject: Subject
    title: str
    next_step: str
    address: str = ""
    # "before" is what Terraform expects, "after" is what is deployed.
    details: tuple[Difference, ...] = ()


@dataclass
class Drift:
    items: list[DriftItem] = field(default_factory=list)
    not_compared: list[NotEvaluated] = field(default_factory=list)
    in_sync: int = 0
    expected: int = 0
    unsupported: dict[str, int] = field(default_factory=dict)


def _redact(found: list[Difference], expected: Expected) -> list[Difference]:
    """Hide both sides: the deployed value of a sensitive setting is just as sensitive."""
    result = []
    for item in found:
        # A rule's path spells out the rule, so the path is cut down as well.
        root = item.path.split(".")[0].split("[")[0]
        if root in expected.redacted:
            item = replace(item, path=root, before=REDACTED, after=REDACTED)
        result.append(item)
    return result


def _redact_subject(subject: Subject, expected: Expected) -> Subject:
    """Hide a sensitive name or ID, and an ARN that spells it out. The address remains."""

    def shown(text: str, instead: str) -> str:
        return instead if any(secret in text for secret in expected.hidden) else text

    return replace(
        subject,
        id=shown(subject.id, REDACTED),
        arn=shown(subject.arn, ""),
        name=shown(subject.name, ""),
    )


def _compare(expected: Expected, actual: Resource) -> list[Difference]:
    deployed = {**actual.config, "tags": user_tags(actual.tags)}
    relevant = {key: deployed.get(key) for key in expected.config}
    found = differences(expected.type, expected.config, relevant, skip=actual.unknown)
    return _redact(found, expected)


def _unread_settings(expected: Expected, actual: Resource) -> NotEvaluated | None:
    unread = sorted(expected.config.keys() & set(actual.unknown))
    if not unread:
        return None
    reason = f"{expected.address}: its {' and '.join(unread)} could not be read"
    subject = _redact_subject(Subject.of(actual), expected)
    return NotEvaluated("terraform", actual.region, reason, subject)


def _why_not_compared(expected: Expected, snapshot: Snapshot) -> str | None:
    """Why an expected resource that was not found cannot be called missing."""
    if expected.account_id and expected.account_id != snapshot.account_id:
        return f"it is in account {expected.account_id}, which this audit did not read"
    if expected.region is None:
        return "it was not found, and the state does not record its region"
    status = snapshot.status_of(expected.type, expected.region)
    if expected.region not in snapshot.regions:
        return f"it is in {expected.region}, which this audit did not read"
    if status is None:
        return f"{expected.type} is excluded from this audit"
    if status is not Status.COMPLETE:
        return f"{expected.type} could not be fully listed in {expected.region}"
    return None


def _subject(expected: Expected, snapshot: Snapshot) -> Subject:
    arn = expected.id if expected.id.startswith("arn:") else ""
    region = expected.region or "unknown"
    subject = Subject(expected.type, expected.id, arn, region, expected.name)
    return _redact_subject(subject, expected)


def detect(state: list[StateResource], snapshot: Snapshot) -> Drift:
    translation = translate(state)
    deployed = {(r.type, r.id): r for r in snapshot.resources}
    result = Drift(expected=len(translation.expected), unsupported=translation.unsupported)
    managed = set(translation.managed)
    for part in translation.detached:
        parent = "bucket" if part.type.startswith("aws_s3_") else "security group"
        reason = f"{part.address}: its {parent} is in none of the given states"
        result.not_compared.append(NotEvaluated("terraform", "unknown", reason))

    for expected in translation.expected:
        actual = deployed.get((expected.type, expected.id))
        # Names such as a function's repeat across regions and accounts. Bucket names do not, and
        # buckets are the only type whose region can be unread.
        if (
            actual
            and expected.type in _KNOWN_BY_NAME
            and expected.region
            and actual.region != expected.region
            and "region" not in actual.unknown
        ):
            actual = next(
                (
                    r
                    for r in snapshot.of_type(expected.type)
                    if r.id == expected.id and r.region == expected.region
                ),
                None,
            )
        if actual is None or expected.account_id not in (None, snapshot.account_id):
            missing = _missing(expected, snapshot)
            if isinstance(missing, NotEvaluated):
                result.not_compared.append(missing)
            else:
                result.items.append(missing)
            continue
        managed |= {actual.arn, actual.id} if actual.type == "ec2/instance" else {actual.arn}
        unread = _unread_settings(expected, actual)
        if unread:
            result.not_compared.append(unread)
        details = _compare(expected, actual)
        if not details:
            result.in_sync += 0 if unread else 1
            continue
        result.items.append(
            DriftItem(
                rule="drift-changed",
                severity=max([Severity.LOW, *(d.rating.severity for d in details)]),
                subject=_redact_subject(Subject.of(actual), expected),
                title=f"Differs from Terraform in {changed_fields(details)}",
                next_step="Run 'terraform plan'. Apply it to restore the recorded settings, or "
                "change the configuration to keep the deployed ones.",
                address=expected.address,
                details=tuple(details),
            )
        )
    for found in _unmanaged(snapshot, managed):
        if isinstance(found, NotEvaluated):
            result.not_compared.append(found)
        else:
            result.items.append(found)
    result.items.sort(
        key=lambda i: (-i.severity, i.rule, i.subject.type, i.subject.region, i.subject.id)
    )
    return result


def _missing(expected: Expected, snapshot: Snapshot) -> DriftItem | NotEvaluated:
    subject = _subject(expected, snapshot)
    reason = _why_not_compared(expected, snapshot)
    if reason:
        return NotEvaluated("terraform", subject.region, f"{expected.address}: {reason}", subject)
    return DriftItem(
        rule="drift-missing",
        severity=max(Severity.MEDIUM, removal_severity(expected.type)),
        subject=subject,
        title="In Terraform state but not deployed",
        next_step="Find out who deleted it. 'terraform apply' would create it again; 'terraform "
        "state rm' accepts the deletion.",
        address=expected.address,
    )


def _attached_to(resource: Resource) -> list[str]:
    value = resource.observed.get("attached_to")
    return [value] if isinstance(value, str) else value or []


def _unmanaged(snapshot: Snapshot, managed: set[str]) -> Iterator[DriftItem | NotEvaluated]:
    for resource in snapshot.of_type(*COMPARED_TYPES):
        if resource.id in managed or resource.arn in managed:
            continue
        manager = resource.managed_by
        if manager and (manager.ephemeral or manager.kind == "cloudformation"):
            continue
        # The disks of an unmanaged instance are part of the same finding as the instance.
        if any(instance not in managed for instance in _attached_to(resource)):
            continue
        # AWS services create these log groups themselves the first time they write to them.
        if resource.type == "logs/log-group" and resource.id.startswith("/aws/"):
            continue
        subject = Subject.of(resource)
        if resource.owner_unread:
            yield NotEvaluated(
                "terraform",
                resource.region,
                "it is in none of the given Terraform states, but its tags could not be read, so "
                "another tool may own it",
                subject,
            )
            continue
        yield DriftItem(
            rule="drift-unmanaged",
            severity=Severity.LOW,
            subject=subject,
            title="Deployed but in none of the given Terraform states",
            next_step="Import it, delete it, or pass the state file of the stack that owns it.",
        )
