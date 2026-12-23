"""Application, network, gateway and classic load balancers, and target groups."""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial
from itertools import batched
from typing import Any

from aws_resource_audit.aws import ownership
from aws_resource_audit.aws.session import Scope
from aws_resource_audit.model import Resource
from aws_resource_audit.normalise import aws_tags, timestamp

_TAGS_PER_CALL = 20


def _tags_by_arn(scope: Scope, arns: list[str]) -> dict[str, dict[str, str]]:
    client = scope.client("elbv2")
    found: dict[str, dict[str, str]] = {}
    for batch in batched(arns, _TAGS_PER_CALL):
        for entry in client.describe_tags(ResourceArns=list(batch))["TagDescriptions"]:
            found[entry["ResourceArn"]] = aws_tags(entry["Tags"])
    return found


def _listeners(scope: Scope, arn: str) -> list[dict[str, Any]]:
    found = scope.pages("elbv2", "describe_listeners", "Listeners", LoadBalancerArn=arn)
    return sorted(
        (
            {
                "port": item.get("Port"),
                "protocol": item.get("Protocol"),
                "ssl_policy": item.get("SslPolicy"),
                "default_actions": sorted(a["Type"] for a in item.get("DefaultActions", [])),
            }
            for item in found
        ),
        key=lambda entry: (entry["port"] or 0, entry["protocol"] or ""),
    )


def load_balancers(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("elbv2", "describe_load_balancers", "LoadBalancers")
    for batch in batched(items, _TAGS_PER_CALL):
        arns = [item["LoadBalancerArn"] for item in batch]
        shared: list[str] = []
        tags_by_arn = scope.read_field(
            shared, "tags", partial(_tags_by_arn, scope, arns), len(arns)
        )
        for item in batch:
            arn = item["LoadBalancerArn"]
            unknown = list(shared)
            tags = (tags_by_arn or {}).get(arn, {})
            yield Resource(
                type="elb/load-balancer",
                id=arn,
                arn=arn,
                region=scope.region,
                name=item["LoadBalancerName"],
                tags=tags,
                config={
                    "name": item["LoadBalancerName"],
                    "kind": item["Type"],
                    # Gateway load balancers have no scheme. The others are public by default.
                    "scheme": item.get("Scheme")
                    or (None if item["Type"] == "gateway" else "internet-facing"),
                    "vpc_id": item.get("VpcId"),
                    "ip_address_type": item.get("IpAddressType"),
                    "subnets": sorted(z["SubnetId"] for z in item.get("AvailabilityZones", [])),
                    "security_groups": sorted(item.get("SecurityGroups", [])),
                    "listeners": scope.read_field(
                        unknown, "listeners", partial(_listeners, scope, arn)
                    ),
                },
                observed={
                    "state": item.get("State", {}).get("Code"),
                    "created_at": timestamp(item.get("CreatedTime")),
                },
                managed_by=ownership.from_tags(tags),
                unknown=tuple(unknown),
            )


def _targets(scope: Scope, arn: str) -> dict[str, int]:
    """Unhealthy ones count too: a group whose targets all fail is broken, not unused."""
    found = scope.client("elbv2").describe_target_health(TargetGroupArn=arn)
    return {"registered": len(found["TargetHealthDescriptions"])}


def target_groups(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("elbv2", "describe_target_groups", "TargetGroups")
    for batch in batched(items, _TAGS_PER_CALL):
        arns = [item["TargetGroupArn"] for item in batch]
        shared: list[str] = []
        tags_by_arn = scope.read_field(
            shared, "tags", partial(_tags_by_arn, scope, arns), len(arns)
        )
        for item in batch:
            arn = item["TargetGroupArn"]
            unknown = list(shared)
            tags = (tags_by_arn or {}).get(arn, {})
            yield Resource(
                type="elb/target-group",
                id=arn,
                arn=arn,
                region=scope.region,
                name=item["TargetGroupName"],
                tags=tags,
                config={
                    "name": item["TargetGroupName"],
                    "protocol": item.get("Protocol"),
                    "port": item.get("Port"),
                    "vpc_id": item.get("VpcId"),
                    "target_type": item.get("TargetType"),
                    "health_check_path": item.get("HealthCheckPath"),
                    "health_check_protocol": item.get("HealthCheckProtocol"),
                },
                observed={
                    "load_balancers": sorted(item.get("LoadBalancerArns", [])),
                    "targets": scope.read_field(unknown, "targets", partial(_targets, scope, arn)),
                },
                managed_by=ownership.from_tags(tags),
                unknown=tuple(unknown),
            )


def _classic_tags(scope: Scope, names: list[str]) -> dict[str, dict[str, str]]:
    found = scope.client("elb").describe_tags(LoadBalancerNames=names)["TagDescriptions"]
    return {entry["LoadBalancerName"]: aws_tags(entry["Tags"]) for entry in found}


def classic_load_balancers(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("elb", "describe_load_balancers", "LoadBalancerDescriptions")
    for batch in batched(items, _TAGS_PER_CALL):
        names = [item["LoadBalancerName"] for item in batch]
        unknown: list[str] = []
        tags_by_name = scope.read_field(
            unknown, "tags", partial(_classic_tags, scope, names), len(names)
        )
        for item in batch:
            name = item["LoadBalancerName"]
            tags = (tags_by_name or {}).get(name, {})
            yield Resource(
                type="elb/classic-load-balancer",
                id=name,
                arn=scope.arn("elasticloadbalancing", f"loadbalancer/{name}"),
                region=scope.region,
                name=name,
                tags=tags,
                config={
                    "scheme": item.get("Scheme"),
                    "vpc_id": item.get("VPCId"),
                    "subnets": sorted(item.get("Subnets", [])),
                    "security_groups": sorted(item.get("SecurityGroups", [])),
                    "listeners": sorted(
                        (
                            {
                                "port": entry["Listener"]["LoadBalancerPort"],
                                "protocol": entry["Listener"]["Protocol"],
                                "instance_port": entry["Listener"]["InstancePort"],
                            }
                            for entry in item.get("ListenerDescriptions", [])
                        ),
                        key=lambda entry: entry["port"],
                    ),
                },
                observed={
                    "created_at": timestamp(item.get("CreatedTime")),
                    "instances": sorted(i["InstanceId"] for i in item.get("Instances", [])),
                },
                managed_by=ownership.from_tags(tags),
                unknown=tuple(unknown),
            )
