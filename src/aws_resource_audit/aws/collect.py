"""Runs the collectors across regions with bounded concurrency.

Each (resource type, region) pair succeeds or fails alone. A failure becomes a gap in the
snapshot's coverage, and everything downstream consults that coverage before it concludes
anything from a resource being absent.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from aws_resource_audit import __version__
from aws_resource_audit.aws import ec2, elb, services
from aws_resource_audit.aws.session import (
    AwsError,
    Clients,
    Identity,
    Scope,
    enabled_regions,
    gap_from,
    identify,
)
from aws_resource_audit.config import ALL_REGIONS
from aws_resource_audit.model import GLOBAL, Coverage, Gap, Resource, Snapshot, Status

# Where to authenticate and list regions when neither the configuration nor the session names one.
_HOME_REGION = "us-east-1"


@dataclass(frozen=True)
class Collector:
    type: str
    run: Callable[[Scope], Iterator[Resource]]
    is_global: bool = False


COLLECTORS = (
    Collector("ec2/instance", ec2.instances),
    Collector("ec2/volume", ec2.volumes),
    Collector("ec2/snapshot", ec2.snapshots),
    Collector("ec2/image", ec2.images),
    Collector("ec2/elastic-ip", ec2.elastic_ips),
    Collector("ec2/network-interface", ec2.network_interfaces),
    Collector("ec2/security-group", ec2.security_groups),
    Collector("ec2/nat-gateway", ec2.nat_gateways),
    Collector("ec2/route-table", ec2.route_tables),
    Collector("ec2/launch-template", ec2.launch_templates),
    Collector("elb/load-balancer", elb.load_balancers),
    Collector("elb/classic-load-balancer", elb.classic_load_balancers),
    Collector("elb/target-group", elb.target_groups),
    Collector("rds/db-instance", services.db_instances),
    Collector("lambda/function", services.functions),
    Collector("logs/log-group", services.log_groups),
    # One call lists every bucket in the account, whatever its region.
    Collector("s3/bucket", services.buckets, is_global=True),
)
RESOURCE_TYPES = tuple(sorted(c.type for c in COLLECTORS))


def _merge(gaps: list[Gap]) -> tuple[Gap, ...]:
    """Fold the same failure on many resources into one gap with a count."""
    merged: dict[tuple[str, str, str], Gap] = {}
    for gap in gaps:
        key = (gap.operation, gap.code, gap.field)
        if key in merged:
            merged[key] = replace(
                merged[key],
                resources=merged[key].resources + gap.resources,
                message=min(merged[key].message, gap.message),
            )
        else:
            merged[key] = gap
    return tuple(merged[key] for key in sorted(merged))


def _collect_one(collector: Collector, scope: Scope) -> tuple[Coverage, list[Resource]]:
    resources: list[Resource] = []
    status = Status.COMPLETE
    failures: list[Gap] = []
    try:
        for resource in collector.run(scope):
            resources.append(resource)
    except AwsError as error:
        status = Status.PARTIAL if resources else Status.FAILED
        failures.append(gap_from(error, operation=collector.type))
    region = GLOBAL if collector.is_global else scope.region
    gaps = _merge(failures + scope.field_gaps)
    return Coverage(collector.type, region, status, gaps), resources


def collect(
    clients: Clients,
    regions: Sequence[str],
    types: Sequence[str] = RESOURCE_TYPES,
    concurrency: int = 8,
    progress: Callable[[str], None] = lambda _: None,
) -> Snapshot:
    # Outside the standard partition, such as in GovCloud, us-east-1 rejects the credentials.
    home = clients.default_region or _HOME_REGION if ALL_REGIONS in regions else regions[0]
    identity: Identity = identify(clients, home)
    names = enabled_regions(clients, home) if ALL_REGIONS in regions else sorted(set(regions))
    captured_at = datetime.now(UTC).replace(microsecond=0)
    selected = [c for c in COLLECTORS if c.type in types]

    coverage: list[Coverage] = []
    resources: list[Resource] = []
    # Detail calls run in their own pool. If they shared the first one, collectors waiting for
    # their details could occupy every worker and deadlock.
    with (
        ThreadPoolExecutor(concurrency, "collect") as pool,
        ThreadPoolExecutor(concurrency, "detail") as details,
    ):
        futures = [
            pool.submit(
                _collect_one, collector, Scope(clients, identity, region, tuple(names), details)
            )
            for collector in selected
            for region in (names[:1] if collector.is_global else names)
        ]
        for done, future in enumerate(futures, 1):
            entry, found = future.result()
            coverage.append(entry)
            resources.extend(found)
            progress(f"{done}/{len(futures)} {entry.type} {entry.region}: {entry.status}")

    return Snapshot(
        account_id=identity.account_id,
        captured_at=captured_at,
        regions=tuple(names),
        types=tuple(sorted(c.type for c in selected)),
        coverage=tuple(sorted(coverage, key=lambda c: (c.type, c.region))),
        resources=tuple(sorted(resources, key=lambda r: (r.type, r.region, r.arn))),
        tool_version=__version__,
    )
