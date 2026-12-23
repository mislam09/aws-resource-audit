"""Rules for unused and orphaned resources.

Each rule names the resource types it depends on. It runs in a region only when every
supporting type was read there completely: a security group looks unused if the network
interfaces using it could not be listed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import cached_property
from typing import Any

from aws_resource_audit.analysis.findings import (
    Analysis,
    Confidence,
    Finding,
    NotEvaluated,
    Subject,
)
from aws_resource_audit.analysis.pricing import is_maximum, monthly_cost
from aws_resource_audit.analysis.tagging import NOT_TAG_CHECKED, check_tags
from aws_resource_audit.config import Config
from aws_resource_audit.model import Resource, Severity, Snapshot, Status


@dataclass(frozen=True)
class Region:
    """One region of a snapshot, as the rules see it."""

    name: str
    snapshot: Snapshot
    config: Config
    baseline: Snapshot | None

    def all(self, *types: str) -> Iterator[Resource]:
        return (r for r in self.snapshot.of_type(*types) if r.region == self.name)

    def age(self, moment: str | None) -> timedelta | None:
        if moment is None:
            return None
        return self.snapshot.captured_at - datetime.fromisoformat(moment)

    @cached_property
    def _earlier(self) -> dict[str, Resource]:
        if self.baseline is None:
            return {}
        return {r.arn: r for r in self.baseline.resources if r.region == self.name}

    def idle_since(self, resource: Resource, idle: Callable[[Resource], bool]) -> datetime | None:
        """When the baseline was taken, if it saw the resource in the same idle state."""
        earlier = self._earlier.get(resource.arn)
        if self.baseline is None or earlier is None or not idle(earlier):
            return None
        return self.baseline.captured_at

    def long_enough(self, since: datetime | None, days: int) -> bool:
        """Whether two sightings are far enough apart to show that a state lasts."""
        if since is None:
            return False
        # Rounded, because a weekly job never runs exactly seven days after the last one.
        return round((self.snapshot.captured_at - since) / timedelta(days=1)) >= max(days, 1)

    def finding(
        self,
        rule: str,
        category: str,
        severity: Severity,
        confidence: Confidence,
        resource: Resource,
        title: str,
        evidence: list[str],
        next_step: str,
        cost_of: list[Resource] | None = None,
    ) -> Finding:
        costs = [monthly_cost(r, self.config.prices) for r in cost_of or []]
        known = [c for c in costs if c is not None]
        if resource.managed_by and resource.managed_by.kind not in ("aws-default", "instance"):
            evidence = [*evidence, f"It is managed by {resource.managed_by}"]
        elif resource.owner_unread:
            evidence = [*evidence, "Its tags could not be read, so another tool may own it"]
        return Finding(
            rule=rule,
            category=category,
            severity=severity,
            confidence=confidence,
            subject=Subject.of(resource),
            title=title,
            evidence=tuple(evidence),
            next_step=next_step,
            # A sum over some of the resources would look like the whole cost.
            monthly_cost=sum(known[1:], known[0]) if known and len(known) == len(costs) else None,
            cost_is_maximum=any(is_maximum(r) for r in cost_of or []),
        )


def _days(age: timedelta) -> str:
    return "1 day" if age.days == 1 else f"{age.days} days"


_STOPPED_AT = re.compile(r"\((\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?:GMT|UTC)\)")


def _stopped_at(resource: Resource) -> str | None:
    """EC2 gives the stop time only inside a message: 'User initiated (2026-01-02 03:04:05 GMT)'."""
    found = _STOPPED_AT.search(resource.observed.get("state_reason") or "")
    if not found:
        return None
    return datetime.fromisoformat(found[1]).replace(tzinfo=UTC).isoformat()


def stopped_instances(region: Region) -> Iterator[Finding]:
    volumes = {v.id: v for v in region.all("ec2/volume")}

    def stopped(resource: Resource) -> bool:
        return resource.observed.get("state") == "stopped"

    for instance in region.all("ec2/instance"):
        # Auto Scaling warm pools keep stopped instances on purpose.
        if not stopped(instance) or (instance.managed_by and instance.managed_by.ephemeral):
            continue
        stopped_at = _stopped_at(instance)
        age = region.age(stopped_at)
        since = region.idle_since(instance, stopped)
        if age is not None and age.days < region.config.thresholds.stopped_instance_days:
            continue
        if stopped_at and age is not None:
            evidence = [f"Stopped for {_days(age)}, since {stopped_at[:10]}"]
        elif since:
            evidence = [f"Stopped, and already stopped in the baseline of {since:%Y-%m-%d}"]
        else:
            evidence = ["Stopped; AWS gives no stop time for it"]
        attached = [volumes[v] for v in instance.observed.get("volumes", []) if v in volumes]
        if attached:
            size = sum(v.config["size_gib"] for v in attached)
            evidence.append(f"Its attached storage, {size} GiB, is still billed")
        yield region.finding(
            "instance-stopped",
            "unused",
            Severity.MEDIUM,
            Confidence.LOW if age is None and not since else Confidence.MEDIUM,
            instance,
            "Instance has been stopped",
            evidence,
            "Ask the owner whether it is started on demand. If not, take an image if the data "
            "matters, then terminate it.",
            cost_of=attached,
        )


def _kubernetes_claim(tags: dict[str, str]) -> str | None:
    return tags.get("kubernetes.io/created-for/pvc/name") or tags.get("CSIVolumeName")


def unattached_volumes(region: Region) -> Iterator[Finding]:
    def unattached(resource: Resource) -> bool:
        return resource.observed.get("state") == "available"

    limit = region.config.thresholds.unattached_volume_days
    for volume in region.all("ec2/volume"):
        if not unattached(volume):
            continue
        age = region.age(volume.observed.get("created_at"))
        if age is not None and age.days < limit:
            continue
        evidence = ["Attached to nothing"]
        if age is not None:
            evidence.append(
                f"Created {_days(age)} ago; AWS does not record when it was last attached"
            )
        confidence = Confidence.MEDIUM
        since = region.idle_since(volume, unattached)
        if since:
            evidence.append(f"It was already unattached in the baseline of {since:%Y-%m-%d}")
        if region.long_enough(since, limit):
            confidence = Confidence.HIGH
        claim = _kubernetes_claim(volume.tags)
        if claim:
            evidence.append(
                f"It backs Kubernetes claim '{claim}', which detaches when no pod uses it"
            )
            confidence = Confidence.LOW
        yield region.finding(
            "volume-unattached",
            "orphaned",
            Severity.MEDIUM,
            confidence,
            volume,
            "Volume is not attached to an instance",
            [*evidence, f"{volume.config['size_gib']} GiB {volume.config['volume_type']}"],
            "Check its tags and source snapshot for an owner. Take a final snapshot, then delete "
            "the volume.",
            cost_of=[volume],
        )


# An address can sit unassociated for the length of a deployment.
_LASTING_DAYS = 1


def unassociated_addresses(region: Region) -> Iterator[Finding]:
    def idle(resource: Resource) -> bool:
        return resource.observed.get("associated") is False

    for address in region.all("ec2/elastic-ip"):
        if not idle(address):
            continue
        evidence = [f"{address.config['public_ip']} is associated with nothing"]
        since = region.idle_since(address, idle)
        if since:
            evidence.append(f"It was already unassociated in the baseline of {since:%Y-%m-%d}")
        yield region.finding(
            "elastic-ip-unassociated",
            "orphaned",
            Severity.MEDIUM,
            Confidence.HIGH if region.long_enough(since, _LASTING_DAYS) else Confidence.MEDIUM,
            address,
            "Elastic IP is not in use",
            evidence,
            "Check that no DNS record or partner allow-list names the address, then release it. "
            "A released address cannot normally be recovered.",
            cost_of=[address],
        )


def unattached_interfaces(region: Region) -> Iterator[Finding]:
    for interface in region.all("ec2/network-interface"):
        manager = interface.managed_by
        if interface.observed.get("status") != "available" or (manager and manager.ephemeral):
            continue
        yield region.finding(
            "network-interface-unattached",
            "orphaned",
            Severity.LOW,
            Confidence.MEDIUM,
            interface,
            "Network interface is not attached",
            [
                "Its status is 'available', and no AWS service manages it",
                f"Description: {interface.config.get('description') or 'none'}",
            ],
            "Delete it if nothing re-attaches it for failover. It holds a private IP address and "
            "keeps its security groups in use.",
        )


def _referenced_groups(resource: Resource) -> set[str]:
    """Security groups named as the source or destination of another group's rules."""
    rules = [*resource.config.get("ingress", []), *resource.config.get("egress", [])]
    return {r["source"] for r in rules if r["source"].startswith("sg-")} - {resource.id}


_GROUP_USERS = (
    "ec2/network-interface",
    "ec2/launch-template",
    "elb/classic-load-balancer",
    "elb/load-balancer",
    "lambda/function",
    "rds/db-instance",
)


def unused_security_groups(region: Region) -> Iterator[Finding]:
    groups = {g.id: g for g in region.all("ec2/security-group")}
    # Interfaces cover anything running. The rest matter when they have no interface right now:
    # an idle Lambda function loses its interfaces, and a launch template never had one.
    named = {
        group for user in region.all(*_GROUP_USERS) for group in user.config["security_groups"]
    }
    # Launch templates can name a group instead of giving its ID.
    in_use = {g.id for g in groups.values() if g.id in named or g.name in named}
    # A group that an in-use group's rules name is load-bearing too, and so on outward.
    frontier = in_use
    while frontier:
        frontier = {
            target for source in frontier for target in _referenced_groups(groups[source])
        } & (groups.keys() - in_use)
        in_use = in_use | frontier

    referenced_by: dict[str, list[str]] = {}
    for group in groups.values():
        for target in _referenced_groups(group):
            referenced_by.setdefault(target, []).append(group.id)

    for group in groups.values():
        if group.id in in_use or (group.managed_by and group.managed_by.ephemeral):
            continue
        evidence = [
            "No network interface, launch template, load balancer, database or function uses it"
        ]
        referrers = sorted(referenced_by.get(group.id, []))
        if referrers:
            evidence.append(
                f"Only the rules of {', '.join(referrers)} name it, and nothing uses those either"
            )
        yield region.finding(
            "security-group-unused",
            "unused",
            Severity.LOW,
            Confidence.LOW if referrers else Confidence.MEDIUM,
            group,
            "Security group is not in use",
            evidence,
            "Check for ECS services scaled to zero, older launch template versions, and rules in "
            "peered VPCs, then delete it."
            + (" Remove the rules that name it first." if referrers else ""),
        )


def unrouted_nat_gateways(region: Region) -> Iterator[Finding]:
    routed = {
        route["target"]
        for table in region.all("ec2/route-table")
        for route in table.config["routes"]
    }
    for gateway in region.all("ec2/nat-gateway"):
        if gateway.id in routed or gateway.observed.get("state") != "available":
            continue
        yield region.finding(
            "nat-gateway-unrouted",
            "unused",
            Severity.MEDIUM,
            Confidence.HIGH,
            gateway,
            "NAT gateway receives no traffic",
            ["No route table in the region has a route to it"],
            "Delete it, then release its Elastic IP. NAT gateways are billed by the hour whether "
            "or not they carry traffic.",
            cost_of=[gateway],
        )


# What EC2 writes when it takes a snapshot for a new image, or copies one along with an image.
# Only at the start: people quote these descriptions in their own.
_MADE_FOR_IMAGE = re.compile(
    r"Created by CreateImage\(i-\w+\) for (ami-\w+)|Copied for DestinationAmi (ami-\w+)"
)
# The console puts this in front of the description of a snapshot that somebody copies.
_COPY_PREFIX = "[Copied snap-"
# Copied snapshots carry this placeholder instead of a real source volume.
_NO_SOURCE_VOLUME = "vol-ffffffff"


_SNAPSHOT_RULES = "snapshot-old, snapshot-orphaned"


def _image_of(snapshot: Resource) -> str | None:
    """The image EC2 made this snapshot for. A copy that somebody made is not for the image."""
    found = _MADE_FOR_IMAGE.match(snapshot.config["description"])
    if not found or (found[1] and snapshot.config.get("volume_id") == _NO_SOURCE_VOLUME):
        return None
    return found[1] or found[2]


def leftover_snapshots(region: Region) -> Iterator[Finding | NotEvaluated]:
    if any("snapshots" in t.unknown for t in region.all("ec2/launch-template")):
        yield NotEvaluated(
            _SNAPSHOT_RULES,
            region.name,
            "an older version took this snapshot, and did not record what launch templates need",
        )
        return
    images = {i.id for i in region.snapshot.of_type("ec2/image")}
    unread = [
        name
        for name in region.snapshot.regions
        if region.snapshot.status_of("ec2/image", name) is not Status.COMPLETE
    ]
    backing = {
        s
        for user in region.all("ec2/image", "ec2/launch-template")
        for s in user.config["snapshots"]
    }
    volumes = {v.id for v in region.all("ec2/volume")}

    for snapshot in region.all("ec2/snapshot"):
        manager = snapshot.managed_by
        # Images and launch templates fail without theirs, and policies expire their own.
        if snapshot.id in backing or (manager and manager.ephemeral):
            continue
        image = _image_of(snapshot)
        if image is None or image in images:
            yield from _old_snapshot(region, snapshot, volumes, copied=image is not None)
        elif snapshot.config.get("volume_id") in volumes:
            yield _orphaned_snapshot(
                region,
                snapshot,
                Confidence.HIGH,
                f"It was made for {image}, which has been deregistered",
                "Delete it. Without the image it can only be used to create a volume.",
            )
        elif unread:
            yield NotEvaluated(
                "snapshot-orphaned",
                region.name,
                f"it was made for {image}, and images were not fully listed in {', '.join(unread)}",
                Subject.of(snapshot),
            )
        else:
            # Without its volume nothing proves that the snapshot, and so the image, is from here.
            yield _orphaned_snapshot(
                region,
                snapshot,
                Confidence.MEDIUM,
                f"It was made for {image}, which is in none of the audited regions",
                "Check that it is not a copy whose image is in a region this audit did not read, "
                "then delete it.",
            )


def _size_limit(snapshot: Resource) -> str:
    size = snapshot.config["volume_size_gib"]
    return f"The source volume was {size} GiB, which is the most the snapshot can hold"


def _orphaned_snapshot(
    region: Region, snapshot: Resource, confidence: Confidence, evidence: str, next_step: str
) -> Finding:
    return region.finding(
        "snapshot-orphaned",
        "orphaned",
        Severity.MEDIUM,
        confidence,
        snapshot,
        "Snapshot outlived its image",
        [evidence, _size_limit(snapshot)],
        next_step,
        cost_of=[snapshot],
    )


def _old_snapshot(
    region: Region, snapshot: Resource, volumes: set[str], copied: bool
) -> Iterator[Finding]:
    age = region.age(snapshot.observed.get("created_at"))
    limit = region.config.thresholds.snapshot_days
    if age is None or age.days < limit:
        return
    evidence = [f"Created {_days(age)} ago; the limit is {limit} days"]
    source = snapshot.config.get("volume_id")
    if (
        copied
        or source == _NO_SOURCE_VOLUME
        or snapshot.config["description"].startswith(_COPY_PREFIX)
    ):
        category, confidence = "unused", Confidence.LOW
        evidence.append("It is a copy of another snapshot, which may be a backup kept on purpose")
        next_step = "Check that it is not kept for disaster recovery, then delete it."
    elif source not in volumes:
        category, confidence = "orphaned", Confidence.LOW
        evidence.append(
            f"Its source volume {source} no longer exists, so this may be the last copy"
        )
        next_step = "Confirm with the owner that the data is not needed, then delete it."
    else:
        category, confidence = "unused", Confidence.MEDIUM
        next_step = "Delete it if newer snapshots of the volume cover the same need."
    yield region.finding(
        "snapshot-old",
        category,
        Severity.LOW,
        confidence,
        snapshot,
        "Snapshot is older than the retention limit",
        [
            *evidence,
            "No image or launch template uses it, and no backup policy manages it",
            _size_limit(snapshot),
        ],
        next_step,
        cost_of=[snapshot],
    )


def _answers_by_default(balancer: Resource) -> bool:
    """Whether every listener's default is a redirect or a fixed response, which need no target."""
    return all(
        {"redirect", "fixed-response"} & set(item["default_actions"])
        for item in balancer.config["listeners"]
    )


def idle_load_balancers(region: Region) -> Iterator[Finding | NotEvaluated]:
    groups_by_balancer: dict[str, list[Resource]] = {}
    for group in region.all("elb/target-group"):
        for arn in group.observed["load_balancers"]:
            groups_by_balancer.setdefault(arn, []).append(group)

    for balancer in region.all("elb/load-balancer"):
        groups = groups_by_balancer.get(balancer.arn, [])
        unread = "listeners" in balancer.unknown or any("targets" in g.unknown for g in groups)
        if unread:
            yield NotEvaluated(
                "load-balancer-idle",
                region.name,
                "its listeners or targets could not be read",
                Subject.of(balancer),
            )
            continue
        if not balancer.config["listeners"]:
            evidence = ["It has no listeners, so it accepts no connections"]
        elif not groups or any(g.observed["targets"]["registered"] for g in groups):
            # A target group names every balancer with a rule that forwards to it. With no group,
            # there are only redirects and fixed responses.
            continue
        else:
            evidence = ["No target is registered in any of its target groups"]
            if _answers_by_default(balancer):
                evidence.append("By default it only redirects or returns a fixed response")
        yield _idle_balancer(region, balancer, evidence)

    for balancer in region.all("elb/classic-load-balancer"):
        if not balancer.observed["instances"]:
            yield _idle_balancer(region, balancer, ["It has no registered instances"])


def _idle_balancer(region: Region, balancer: Resource, evidence: list[str]) -> Finding:
    created = balancer.observed.get("created_at")
    return region.finding(
        "load-balancer-idle",
        "unused",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        balancer,
        "Load balancer has nothing behind it",
        [*evidence, *([f"Created {created[:10]}"] if created else [])],
        "Check that no service scaled to zero registers here, and that no DNS record points to "
        "it, then delete it.",
        cost_of=[balancer],
    )


def unattached_target_groups(region: Region) -> Iterator[Finding]:
    for group in region.all("elb/target-group"):
        if group.observed["load_balancers"]:
            continue
        yield region.finding(
            "target-group-unattached",
            "orphaned",
            Severity.LOW,
            Confidence.MEDIUM,
            group,
            "Target group belongs to no load balancer",
            ["No listener or rule forwards to it"],
            "Check that no deployment swaps it in (blue/green), then delete it. It costs nothing.",
        )


def stopped_databases(region: Region) -> Iterator[Finding]:
    for database in region.all("rds/db-instance"):
        if database.observed.get("state") != "stopped":
            continue
        yield region.finding(
            "db-instance-stopped",
            "unused",
            Severity.MEDIUM,
            Confidence.MEDIUM,
            database,
            "Database is stopped",
            [
                "RDS starts a stopped instance again after seven days",
                f"{database.config['allocated_storage_gib']} GiB of storage is still billed",
            ],
            "If it is no longer needed, take a final snapshot and delete it.",
        )


_LAMBDA_LOGS = "/aws/lambda/"
# Lambda@Edge writes to groups named after the home region, in whichever region served the request.
_EDGE_LOGS = re.compile(r"/aws/lambda/[a-z]{2}(-[a-z]+)+-\d\..+")


def orphaned_log_groups(region: Region) -> Iterator[Finding]:
    logs_to = {f.id: f.observed["log_group"] for f in region.all("lambda/function")}
    in_use = set(logs_to.values())
    for group in region.all("logs/log-group"):
        name = group.id
        if not name.startswith(_LAMBDA_LOGS) or name in in_use or _EDGE_LOGS.fullmatch(name):
            continue
        function = name.removeprefix(_LAMBDA_LOGS)
        moved_to = logs_to.get(function)
        if moved_to:
            title = "Log group is no longer used by its function"
            evidence = f"Function {function} exists, and it logs to {moved_to} instead"
        else:
            title = "Log group outlived its function"
            evidence = f"No function in the region logs to it, and {function} does not exist"
        retention = group.config.get("retention_days")
        stored = group.observed.get("stored_bytes") or 0
        yield region.finding(
            "log-group-orphaned",
            "orphaned",
            Severity.LOW,
            Confidence.LOW if moved_to else Confidence.MEDIUM,
            group,
            title,
            [
                evidence,
                f"It stores {stored / 1024**2:.1f} MiB and "
                + (f"keeps logs for {retention} days" if retention else "never expires them"),
            ],
            "Delete it, or set a retention period if the logs must be kept.",
            cost_of=[group],
        )


@dataclass(frozen=True)
class Rule:
    name: str
    subjects: tuple[str, ...]
    check: Callable[[Region], Iterator[Any]]
    needs: tuple[str, ...] = ()


RULES = (
    Rule("instance-stopped", ("ec2/instance",), stopped_instances),
    Rule("volume-unattached", ("ec2/volume",), unattached_volumes),
    Rule("elastic-ip-unassociated", ("ec2/elastic-ip",), unassociated_addresses),
    Rule("network-interface-unattached", ("ec2/network-interface",), unattached_interfaces),
    Rule(
        "security-group-unused",
        ("ec2/security-group",),
        unused_security_groups,
        # A group's referrers are groups too, so a partial list of groups is not enough.
        needs=("ec2/security-group", *_GROUP_USERS),
    ),
    Rule(
        "nat-gateway-unrouted",
        ("ec2/nat-gateway",),
        unrouted_nat_gateways,
        needs=("ec2/route-table",),
    ),
    Rule(
        _SNAPSHOT_RULES,
        ("ec2/snapshot",),
        leftover_snapshots,
        needs=("ec2/image", "ec2/launch-template", "ec2/volume"),
    ),
    Rule(
        "load-balancer-idle",
        ("elb/load-balancer", "elb/classic-load-balancer"),
        idle_load_balancers,
        needs=("elb/target-group",),
    ),
    Rule("target-group-unattached", ("elb/target-group",), unattached_target_groups),
    Rule("db-instance-stopped", ("rds/db-instance",), stopped_databases),
    Rule(
        "log-group-orphaned", ("logs/log-group",), orphaned_log_groups, needs=("lambda/function",)
    ),
)


def _why_unreadable(snapshot: Snapshot, type_: str, region: str) -> str:
    entry = next(c for c in snapshot.coverage if c.type == type_ and c.region == region)
    reason = next((g.reason for g in entry.gaps if not g.field), "unreadable")
    partly = "only partly listed" if entry.status is Status.PARTIAL else "not listed"
    return f"{type_} was {partly} ({reason})"


def _blocker(rule: Rule, snapshot: Snapshot, region: str) -> str | None:
    for type_ in rule.needs:
        status = snapshot.status_of(type_, region)
        if status is None:
            return f"{type_} is excluded from this audit"
        if status is not Status.COMPLETE:
            return _why_unreadable(snapshot, type_, region)
    for type_ in rule.subjects:
        if snapshot.status_of(type_, region) in (Status.PARTIAL, Status.FAILED):
            return _why_unreadable(snapshot, type_, region)
    return None


def _tag_blockers(snapshot: Snapshot) -> Iterator[NotEvaluated]:
    for entry in snapshot.coverage:
        if entry.status is not Status.COMPLETE and entry.type not in NOT_TAG_CHECKED:
            reason = _why_unreadable(snapshot, entry.type, entry.region)
            yield NotEvaluated("tag-policy", entry.region, reason)


def analyse(snapshot: Snapshot, config: Config, baseline: Snapshot | None = None) -> Analysis:
    result = Analysis()

    def add(items: Iterator[Any]) -> None:
        for item in items:
            if isinstance(item, NotEvaluated):
                result.not_evaluated.append(item)
            else:
                result.findings.append(item)

    for name in snapshot.regions:
        region = Region(name, snapshot, config, baseline)
        for rule in RULES:
            if all(snapshot.status_of(t, name) is None for t in rule.subjects):
                continue
            reason = _blocker(rule, snapshot, name)
            if reason:
                result.not_evaluated.append(NotEvaluated(rule.name, name, reason))
            # What was listed before a failure exists, so it can still be judged, provided the
            # types it is judged against are complete.
            if all(snapshot.status_of(t, name) is Status.COMPLETE for t in rule.needs):
                add(rule.check(region))
    add(check_tags(snapshot, config.tags))
    result.not_evaluated.extend(_tag_blockers(snapshot))

    order = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}
    result.findings.sort(
        key=lambda f: (-f.severity, order[f.confidence], f.rule, f.subject.region, f.subject.arn)
    )
    return result
