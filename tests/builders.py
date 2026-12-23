"""Small constructors for the inventory model, so tests state only what matters to them."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from aws_resource_audit.aws.collect import RESOURCE_TYPES
from aws_resource_audit.model import GLOBAL, Coverage, Gap, Manager, Resource, Snapshot, Status
from aws_resource_audit.normalise import rule, sorted_rules

ACCOUNT = "123456789012"
REGION = "us-east-1"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def resource(
    type_: str,
    id_: str,
    *,
    config: dict[str, Any] | None = None,
    observed: dict[str, Any] | None = None,
    tags: dict[str, str] | None = None,
    region: str = REGION,
    name: str = "",
    managed_by: Manager | None = None,
    unknown: tuple[str, ...] = (),
) -> Resource:
    service, kind = type_.split("/")
    return Resource(
        type=type_,
        id=id_,
        arn=f"arn:aws:{service}:{region}:{ACCOUNT}:{kind}/{id_}",
        region=region,
        name=name,
        tags=tags or {},
        config=config or {},
        observed=observed or {},
        managed_by=managed_by,
        unknown=unknown,
    )


def security_group(
    id_: str,
    ingress: list[dict[str, Any]] | None = None,
    egress: list[dict[str, Any]] | None = None,
    **kwargs: Any,
) -> Resource:
    kwargs.setdefault("name", id_)
    return resource(
        "ec2/security-group",
        id_,
        config={
            "name": kwargs["name"],
            "description": "test",
            "vpc_id": "vpc-1",
            "ingress": sorted_rules(ingress or []),
            "egress": sorted_rules(egress or []),
        },
        **kwargs,
    )


def interface(id_: str, *groups: str, **observed: Any) -> Resource:
    return resource(
        "ec2/network-interface",
        id_,
        config={"security_groups": list(groups), "interface_type": "interface"},
        observed={"status": "in-use", "attached_to": "i-1", **observed},
    )


def tcp(port: int, source: str, description: str = "") -> dict[str, Any]:
    return rule("tcp", port, port, source, description)


def snapshot(
    *resources: Resource,
    regions: tuple[str, ...] = (REGION,),
    types: tuple[str, ...] = RESOURCE_TYPES,
    broken: dict[tuple[str, str], Status] | None = None,
    account_id: str = ACCOUNT,
    captured_at: datetime = NOW,
) -> Snapshot:
    """A snapshot that read everything, except the (type, region) pairs named in ``broken`` and
    the fields that a resource names as unknown."""
    coverage = []
    for type_ in types:
        for region in (GLOBAL,) if type_ == "s3/bucket" else regions:
            status = (broken or {}).get((type_, region), Status.COMPLETE)
            unread = Counter(
                field
                for r in resources
                if r.type == type_ and region in (r.region, GLOBAL)
                for field in r.unknown
            )
            if status is not Status.COMPLETE:
                unread[""] = 0
            gaps = tuple(
                Gap("Describe", "access-denied", "AccessDenied", "not authorized", field, count)
                for field, count in sorted(unread.items())
            )
            coverage.append(Coverage(type_, region, status, gaps))
    return Snapshot(
        account_id=account_id,
        captured_at=captured_at,
        regions=regions,
        types=types,
        coverage=tuple(coverage),
        resources=resources,
    )
