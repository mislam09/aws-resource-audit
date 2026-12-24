"""Compares two snapshots.

A resource counts as removed only if its type was read completely in its region in the later
snapshot, and as added only if it was read completely in the earlier one. Anything else is
reported as not compared.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aws_resource_audit.analysis.findings import NotEvaluated, Subject
from aws_resource_audit.compare.difference import Difference, differences, risks
from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import GLOBAL, Coverage, Resource, Severity, Snapshot, Status
from aws_resource_audit.normalise import user_tags

# Losing one of these loses data or takes something down.
_REMOVAL = {
    "rds/db-instance": Severity.HIGH,
    "s3/bucket": Severity.HIGH,
    "ec2/network-interface": Severity.LOW,
    "ec2/launch-template": Severity.LOW,
    "logs/log-group": Severity.LOW,
}
_HOLDS_DATA = {"ec2/volume", "ec2/snapshot"}

# Their ARN holds only a name, so one that is deleted and created again keeps it. The creation date
# of a bucket is no help here, because it can also move when the bucket is edited.
_KNOWN_BY_NAME = {"elb/classic-load-balancer", "logs/log-group", "rds/db-instance"}

# States that pass, and the one they lead to. Any other state is compared as it is.
_PASSING_STATES = {
    "ec2/instance": {"pending": "running", "stopping": "stopped"},
    "rds/db-instance": {
        "stopping": "stopped",
        **dict.fromkeys(
            (
                "backing-up",
                "configuring-enhanced-monitoring",
                "configuring-iam-database-auth",
                "configuring-log-exports",
                "converting-to-vpc",
                "creating",
                "maintenance",
                "modifying",
                "moving-to-vpc",
                "rebooting",
                "renaming",
                "resetting-master-credentials",
                "starting",
                "storage-config-upgrade",
                "storage-initialization",
                "storage-optimization",
                "upgrading",
            ),
            "available",
        ),
    },
}


@dataclass(frozen=True)
class Change:
    rule: str
    severity: Severity
    subject: Subject
    title: str
    next_step: str
    details: tuple[Difference, ...] = ()


NEXT_STEP = (
    "If nobody expected a change, look the resource up in CloudTrail to see who made it and when."
)


@dataclass(frozen=True)
class Churn:
    """Resources that something else creates and deletes, counted instead of listed."""

    manager: str
    type: str
    region: str
    before: int
    after: int
    added: int
    removed: int


@dataclass
class Comparison:
    before: datetime
    after: datetime
    changes: list[Change] = field(default_factory=list)
    churn: list[Churn] = field(default_factory=list)
    not_compared: list[NotEvaluated] = field(default_factory=list)
    # What this comparison covers and the baseline failed to read. A change there is invisible.
    baseline_gaps: list[Coverage] = field(default_factory=list)
    # This snapshot failed to read something that may have changed since the baseline. If it took
    # the baseline's place, that change would never be reported.
    keep_baseline: bool = False


def removal_severity(type_: str) -> Severity:
    return _REMOVAL.get(type_, Severity.MEDIUM)


def _observed(resource: Resource) -> dict[str, Any]:
    """The parts of a resource's running state that are worth reporting when they change."""
    seen = resource.observed
    match resource.type:
        case "ec2/instance" | "rds/db-instance":
            return {"state": seen.get("state")}
        case "ec2/volume":
            return {"attached_to": seen.get("attached_to")}
        case "ec2/elastic-ip":
            return {"associated": seen.get("associated")}
        case "elb/target-group":
            return {"load_balancers": seen.get("load_balancers")}
    return {}


def _comparable(resource: Resource) -> dict[str, Any]:
    return {**resource.config, **_observed(resource), "tags": user_tags(resource.tags)}


def _lasting_state(resource: Resource) -> Any:
    state: Any = resource.observed.get("state")
    return _PASSING_STATES.get(resource.type, {}).get(state, state)


def _modified(before: Resource, after: Resource) -> list[Difference]:
    skip = {*before.unknown, *after.unknown}
    old, new = _lasting_state(before), _lasting_state(after)
    if old == new or None in (old, new):
        skip.add("state")
    return differences(after.type, _comparable(before), _comparable(after), skip)


def _recreated(before: Resource, after: Resource) -> bool:
    old, new = before.observed.get("created_at"), after.observed.get("created_at")
    if after.type not in _KNOWN_BY_NAME or old is None:
        return False
    # A database has no date until it is up. By the next audit, nothing would show what happened.
    return old != new if new else after.observed.get("state") == "creating"


def changed_fields(details: list[Difference]) -> str:
    # dict.fromkeys keeps the order of severity while removing repeats.
    names = list(dict.fromkeys(d.path.split("[")[0] for d in details))
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _change(rule: str, base: Severity, resource: Resource, title: str, details: Any) -> Change:
    severity = max([base, *(d.rating.severity for d in details)])
    # The audit never asks for the tags of a launch template, so it did not fail to read them.
    asked = resource.type != "ec2/launch-template"
    if rule != "resource-changed" and asked and resource.owner_unread:
        # With its tags, this might have been counted as churn.
        title += ", but its tags could not be read, so another tool may have done this"
    return Change(rule, severity, Subject.of(resource), title, NEXT_STEP, tuple(details))


def _replacements(
    removed: list[Resource], added: list[Resource]
) -> Iterator[tuple[Resource, Resource]]:
    """Pair a removed resource with a new one of the same type and name.

    Terraform and deployment tools replace resources under a new ID. Only unambiguous names
    are paired.
    """

    def key(resource: Resource) -> tuple[str, str, str]:
        return (resource.type, resource.region, resource.name)

    removed_names, added_names = Counter(map(key, removed)), Counter(map(key, added))
    by_key = {key(r): r for r in added}
    for old in removed:
        k = key(old)
        if old.name and removed_names[k] == added_names[k] == 1:
            yield old, by_key[k]


def compare(before: Snapshot, after: Snapshot) -> Comparison:
    if before.account_id != after.account_id:
        raise AuditError(
            f"the snapshots are from different accounts: {before.account_id} and {after.account_id}"
        )
    if before.captured_at > after.captured_at:
        raise AuditError(
            f"the baseline ({before.captured_at:%Y-%m-%d %H:%M}) is newer than the snapshot it is "
            f"compared with ({after.captured_at:%Y-%m-%d %H:%M})"
        )
    result = Comparison(before.captured_at, after.captured_at)
    result.baseline_gaps = [
        c for c in before.gaps if c.type in after.types and c.region in (GLOBAL, *after.regions)
    ]
    old = {r.arn: r for r in before.resources}
    new = {r.arn: r for r in after.resources}

    for arn in old.keys() & new.keys():
        details = _modified(old[arn], new[arn])
        if _recreated(old[arn], new[arn]):
            # What the old one held is gone, just as if it had only been removed.
            severity = removal_severity(new[arn].type)
            title = "Replaced by a new one of the same name"
            if created := new[arn].observed.get("created_at"):
                title += f", created {created}"
            result.changes.append(_change("resource-replaced", severity, new[arn], title, details))
        elif details:
            title = f"Changed {changed_fields(details)}"
            result.changes.append(
                _change("resource-changed", Severity.INFO, new[arn], title, details)
            )

    def readable(snapshot: Snapshot, resource: Resource) -> bool:
        return snapshot.status_of(resource.type, resource.region) is Status.COMPLETE

    removed = [r for a, r in old.items() if a not in new and readable(after, r)]
    added = [r for a, r in new.items() if a not in old and readable(before, r)]
    result.churn = _count_churn(
        old,
        new,
        [r for r in removed if _is_churn(r)],
        [r for r in added if _is_churn(r) and not _is_exposed(r)],
    )
    removed = [r for r in removed if not _is_churn(r)]
    added = [r for r in added if not _is_churn(r) or _is_exposed(r)]

    replaced = set()
    for gone, fresh in _replacements(removed, added):
        replaced |= {gone.arn, fresh.arn}
        base = Severity.MEDIUM if gone.type in _HOLDS_DATA else Severity.LOW
        result.changes.append(
            _change(
                "resource-replaced",
                base,
                fresh,
                f"Replaced {gone.id.rsplit(':', 1)[-1]}",
                _modified(gone, fresh),
            )
        )
    for resource in removed:
        if resource.arn not in replaced:
            severity = removal_severity(resource.type)
            result.changes.append(_change("resource-removed", severity, resource, "Removed", []))
    for resource in added:
        if resource.arn not in replaced:
            details = risks(resource.type, resource.config, resource.unknown)
            result.changes.append(
                _change("resource-added", Severity.LOW, resource, "Added", details)
            )

    result.changes.sort(
        key=lambda c: (-c.severity, c.rule, c.subject.type, c.subject.region, c.subject.arn)
    )
    result.not_compared = list(_not_compared(before, after))
    result.keep_baseline = _shows_more(before, after)
    return result


def _shows_more(before: Snapshot, after: Snapshot) -> bool:
    """Whether ``before`` allows a later comparison to see changes that ``after`` would hide.

    What neither could read does not count. Otherwise one bucket that is closed to the audit would
    keep the first baseline in place for good.
    """
    unfinished = {(c.type, c.region) for c in after.coverage if c.status is not Status.COMPLETE}
    if any(
        c.status is Status.COMPLETE and (c.type, c.region) in unfinished for c in before.coverage
    ):
        return True
    known = {r.arn: r for r in before.resources}
    for resource in after.resources:
        old = known.pop(resource.arn, None)
        unread = set(resource.unknown)
        # A bucket whose region could not be read may be in any that the baseline covers.
        regions = before.regions if "region" in unread else (resource.region,)
        if old is not None:
            unread -= set(old.unknown)
        elif any(before.status_of(resource.type, r) is Status.COMPLETE for r in regions):
            # It is reported as new, together with its risky settings once those can be read.
            unread.discard("tags")
        else:
            continue
        if unread:
            return True
    # What is left was deleted, unless its type could not be listed to the end.
    return any(unfinished & {(r.type, r.region), (r.type, GLOBAL)} for r in known.values())


def _is_churn(resource: Resource) -> bool:
    return resource.managed_by is not None and resource.managed_by.ephemeral


def _is_exposed(resource: Resource) -> bool:
    """Risky enough to report whoever created it, such as a cluster opening a database port."""
    found = risks(resource.type, resource.config, resource.unknown)
    return any(d.rating.severity is Severity.HIGH for d in found)


def _count_churn(
    old: dict[str, Resource],
    new: dict[str, Resource],
    removed: list[Resource],
    added: list[Resource],
) -> list[Churn]:
    def key(resource: Resource) -> tuple[str, str, str] | None:
        manager = resource.managed_by
        if manager is None or not manager.ephemeral:
            return None
        # A service names each interface differently, and each instance has its own ID, so
        # those are grouped by kind alone.
        named = manager.kind not in ("aws-default", "aws-service", "instance")
        return (str(manager) if named else manager.kind, resource.type, resource.region)

    before, after = Counter(map(key, old.values())), Counter(map(key, new.values()))
    gained, lost = Counter(map(key, added)), Counter(map(key, removed))
    return [
        Churn(*k, before=before[k], after=after[k], added=gained[k], removed=lost[k])
        for k in sorted(k for k in gained.keys() | lost.keys() if k)
    ]


def _not_compared(before: Snapshot, after: Snapshot) -> Iterator[NotEvaluated]:
    for region in sorted({*before.regions, *after.regions}):
        sides = [
            name
            for name, side in (("baseline", before), ("current snapshot", after))
            if region not in side.regions
        ]
        if sides:
            yield NotEvaluated("changes", region, f"the {sides[0]} does not cover this region")
            continue
        for type_ in sorted({*before.types, *after.types}):
            if type_ != "s3/bucket":
                yield from _side_gaps(before, after, type_, region)
    yield from _side_gaps(before, after, "s3/bucket", GLOBAL)


def _side_gaps(
    before: Snapshot, after: Snapshot, type_: str, region: str
) -> Iterator[NotEvaluated]:
    for name, side in (("baseline", before), ("current snapshot", after)):
        if type_ not in side.types:
            other = after if side is before else before
            if type_ in other.types:
                yield NotEvaluated("changes", region, f"the {name} does not include {type_}")
            continue
        entry = next(c for c in side.coverage if c.type == type_ and c.region == region)
        for gap in entry.gaps:
            what = f"{gap.field} of {gap.resources} {type_}" if gap.field else type_
            partly = " completely" if entry.status is Status.PARTIAL and not gap.field else ""
            yield NotEvaluated(
                "changes", region, f"the {name} could not read {what}{partly} ({gap.reason})"
            )
