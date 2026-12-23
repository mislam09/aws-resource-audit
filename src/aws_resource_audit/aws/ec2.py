"""EC2 and VPC collectors."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from aws_resource_audit.aws import ownership
from aws_resource_audit.aws.session import Scope
from aws_resource_audit.model import Manager, Resource
from aws_resource_audit.normalise import aws_rules, aws_tags, cidr, role_name, timestamp


def _group_ids(groups: list[dict[str, Any]] | None) -> list[str]:
    return sorted(g["GroupId"] for g in groups or [])


_MAPPINGS = "BlockDeviceMappings"


def _backing_snapshots(mappings: Iterable[dict[str, Any]]) -> list[str]:
    """The snapshots that an image or launch template creates its volumes from."""
    found = {m.get("Ebs", {}).get("SnapshotId") for m in mappings}
    return sorted(found - {None, ""})


def _pages(
    scope: Scope, operation: str, key: str, page_size: int = 500, **kwargs: Any
) -> Iterator[Any]:
    """Without a page size EC2 returns everything at once, and throttles such calls harder."""
    return scope.pages("ec2", operation, key, PaginationConfig={"PageSize": page_size}, **kwargs)


def instances(scope: Scope) -> Iterator[Resource]:
    for reservation in _pages(scope, "describe_instances", "Reservations"):
        for item in reservation["Instances"]:
            state = item["State"]["Name"]
            # Terminated instances stay listed for about an hour.
            if state in ("terminated", "shutting-down"):
                continue
            tags = aws_tags(item.get("Tags"))
            yield Resource(
                type="ec2/instance",
                id=item["InstanceId"],
                arn=scope.arn("ec2", f"instance/{item['InstanceId']}"),
                region=scope.region,
                name=tags.get("Name", ""),
                tags=tags,
                config={
                    "instance_type": item["InstanceType"],
                    "image_id": item.get("ImageId"),
                    "availability_zone": item.get("Placement", {}).get("AvailabilityZone"),
                    "subnet_id": item.get("SubnetId"),
                    "key_name": item.get("KeyName"),
                    "iam_instance_profile": role_name(item.get("IamInstanceProfile", {}).get("Arn"))
                    if item.get("IamInstanceProfile")
                    else None,
                    "security_groups": _group_ids(item.get("SecurityGroups")),
                    "imds_tokens": item.get("MetadataOptions", {}).get("HttpTokens"),
                    "detailed_monitoring": item.get("Monitoring", {}).get("State") == "enabled",
                    "source_dest_check": item.get("SourceDestCheck"),
                },
                observed={
                    "state": state,
                    "state_reason": item.get("StateTransitionReason") or None,
                    "launched_at": timestamp(item.get("LaunchTime")),
                    "public_ip": item.get("PublicIpAddress"),
                    "volumes": sorted(
                        m["Ebs"]["VolumeId"]
                        for m in item.get("BlockDeviceMappings", [])
                        if "Ebs" in m
                    ),
                },
                managed_by=ownership.from_tags(tags),
            )


def volumes(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_volumes", "Volumes"):
        tags = aws_tags(item.get("Tags"))
        yield Resource(
            type="ec2/volume",
            id=item["VolumeId"],
            arn=scope.arn("ec2", f"volume/{item['VolumeId']}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={
                "size_gib": item["Size"],
                "volume_type": item["VolumeType"],
                "iops": item.get("Iops"),
                "throughput": item.get("Throughput"),
                "encrypted": item.get("Encrypted", False),
                "kms_key_id": item.get("KmsKeyId"),
                "availability_zone": item["AvailabilityZone"],
                "snapshot_id": item.get("SnapshotId") or None,
            },
            observed={
                "state": item["State"],
                "created_at": timestamp(item.get("CreateTime")),
                "attached_to": sorted(
                    a["InstanceId"] for a in item.get("Attachments", []) if a.get("InstanceId")
                ),
            },
            managed_by=ownership.of_volume(item, tags),
        )


def snapshots(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        tags = aws_tags(item.get("Tags"))
        yield Resource(
            type="ec2/snapshot",
            id=item["SnapshotId"],
            arn=scope.arn("ec2", f"snapshot/{item['SnapshotId']}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={
                "volume_id": item.get("VolumeId"),
                "volume_size_gib": item.get("VolumeSize"),
                "encrypted": item.get("Encrypted", False),
                "description": item.get("Description", ""),
            },
            observed={
                "state": item.get("State"),
                "created_at": timestamp(item.get("StartTime")),
            },
            managed_by=ownership.from_tags(tags),
        )


def images(scope: Scope) -> Iterator[Resource]:
    # Without IncludeDisabled a disabled image looks deregistered, and its snapshots orphaned.
    for item in _pages(scope, "describe_images", "Images", Owners=["self"], IncludeDisabled=True):
        tags = aws_tags(item.get("Tags"))
        yield Resource(
            type="ec2/image",
            id=item["ImageId"],
            arn=scope.arn("ec2", f"image/{item['ImageId']}"),
            region=scope.region,
            name=item.get("Name", ""),
            tags=tags,
            config={
                "public": item.get("Public", False),
                "snapshots": _backing_snapshots(item.get(_MAPPINGS, [])),
            },
            observed={
                "state": item.get("State"),
                "created_at": timestamp(item.get("CreationDate")),
            },
            managed_by=ownership.from_tags(tags),
        )


def elastic_ips(scope: Scope) -> Iterator[Resource]:
    # DescribeAddresses returns everything in one response; it has no pages.
    for item in scope.client("ec2").describe_addresses()["Addresses"]:
        tags = aws_tags(item.get("Tags"))
        address_id = item.get("AllocationId") or item["PublicIp"]
        yield Resource(
            type="ec2/elastic-ip",
            id=address_id,
            arn=scope.arn("ec2", f"elastic-ip/{address_id}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={"public_ip": item["PublicIp"]},
            observed={
                "associated": bool(item.get("AssociationId") or item.get("InstanceId")),
                "instance_id": item.get("InstanceId") or None,
                "network_interface_id": item.get("NetworkInterfaceId") or None,
            },
            managed_by=Manager("aws-service", item["ServiceManaged"])
            if item.get("ServiceManaged")
            else ownership.from_tags(tags),
        )


def network_interfaces(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_network_interfaces", "NetworkInterfaces"):
        tags = aws_tags(item.get("TagSet"))
        interface_id = item["NetworkInterfaceId"]
        yield Resource(
            type="ec2/network-interface",
            id=interface_id,
            arn=scope.arn("ec2", f"network-interface/{interface_id}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={
                "description": item.get("Description", ""),
                "interface_type": item.get("InterfaceType", "interface"),
                "subnet_id": item.get("SubnetId"),
                "security_groups": _group_ids(item.get("Groups")),
                "source_dest_check": item.get("SourceDestCheck"),
            },
            observed={
                "status": item.get("Status"),
                "attached_to": (item.get("Attachment") or {}).get("InstanceId"),
            },
            managed_by=ownership.of_interface(item, tags),
        )


def security_groups(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_security_groups", "SecurityGroups"):
        tags = aws_tags(item.get("Tags"))
        yield Resource(
            type="ec2/security-group",
            id=item["GroupId"],
            arn=scope.arn("ec2", f"security-group/{item['GroupId']}"),
            region=scope.region,
            name=item["GroupName"],
            tags=tags,
            config={
                "name": item["GroupName"],
                "description": item.get("Description", ""),
                "vpc_id": item.get("VpcId"),
                "ingress": aws_rules(item.get("IpPermissions", []), item["OwnerId"]),
                "egress": aws_rules(item.get("IpPermissionsEgress", []), item["OwnerId"]),
            },
            # Every VPC has a "default" group that cannot be deleted.
            managed_by=Manager("aws-default", "")
            if item["GroupName"] == "default"
            else ownership.from_tags(tags),
        )


def nat_gateways(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_nat_gateways", "NatGateways"):
        if item["State"] in ("deleting", "deleted"):
            continue
        tags = aws_tags(item.get("Tags"))
        yield Resource(
            type="ec2/nat-gateway",
            id=item["NatGatewayId"],
            arn=scope.arn("ec2", f"natgateway/{item['NatGatewayId']}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={
                "connectivity_type": item.get("ConnectivityType", "public"),
                "subnet_id": item.get("SubnetId"),
                "vpc_id": item.get("VpcId"),
                "allocation_ids": sorted(
                    a["AllocationId"]
                    for a in item.get("NatGatewayAddresses", [])
                    if a.get("AllocationId")
                ),
            },
            observed={
                "state": item["State"],
                "created_at": timestamp(item.get("CreateTime")),
            },
            managed_by=ownership.from_tags(tags),
        )


_ROUTE_TARGETS = (
    "GatewayId",
    "NatGatewayId",
    "TransitGatewayId",
    "VpcPeeringConnectionId",
    "EgressOnlyInternetGatewayId",
    "LocalGatewayId",
    "CarrierGatewayId",
    "CoreNetworkArn",
    # An instance route also lists the interface, so the more specific one comes first.
    "InstanceId",
    "NetworkInterfaceId",
)


def _route(item: dict[str, Any]) -> dict[str, str]:
    destination = (
        item.get("DestinationCidrBlock")
        or item.get("DestinationIpv6CidrBlock")
        or item.get("DestinationPrefixListId", "")
    )
    target = next((item[key] for key in _ROUTE_TARGETS if item.get(key)), "none")
    return {"destination": cidr(destination), "target": target}


def route_tables(scope: Scope) -> Iterator[Resource]:
    for item in _pages(scope, "describe_route_tables", "RouteTables", page_size=100):
        tags = aws_tags(item.get("Tags"))
        associations = item.get("Associations", [])
        main = any(a.get("Main") for a in associations)
        yield Resource(
            type="ec2/route-table",
            id=item["RouteTableId"],
            arn=scope.arn("ec2", f"route-table/{item['RouteTableId']}"),
            region=scope.region,
            name=tags.get("Name", ""),
            tags=tags,
            config={
                "vpc_id": item.get("VpcId"),
                "main": main,
                "subnets": sorted(a["SubnetId"] for a in associations if a.get("SubnetId")),
                "routes": sorted(
                    # Propagated routes follow the VPN or Direct Connect peer, not a decision.
                    (
                        _route(r)
                        for r in item.get("Routes", [])
                        if r.get("Origin") != "EnableVgwRoutePropagation"
                    ),
                    key=lambda r: (r["destination"], r["target"]),
                ),
            },
            managed_by=Manager("aws-default", "") if main and not tags else None,
        )


def launch_templates(scope: Scope) -> Iterator[Resource]:
    """The default and latest version of each template, which keep AMIs, snapshots and groups in
    use."""
    versions: dict[str, dict[int, dict[str, Any]]] = {}
    names: dict[str, str] = {}
    for item in _pages(
        scope,
        "describe_launch_template_versions",
        "LaunchTemplateVersions",
        page_size=200,
        Versions=["$Default", "$Latest"],
    ):
        template_id = item["LaunchTemplateId"]
        names[template_id] = item["LaunchTemplateName"]
        # One version that is both default and latest is returned twice.
        versions.setdefault(template_id, {})[item["VersionNumber"]] = item["LaunchTemplateData"]
    for template_id, by_number in versions.items():
        used = list(by_number.values())
        # Groups may be given by ID or, in a default VPC, by name.
        groups = {
            g
            for data in used
            for g in [*data.get("SecurityGroupIds", []), *data.get("SecurityGroups", [])]
        } | {
            g
            for data in used
            for interface in data.get("NetworkInterfaces", [])
            for g in interface.get("Groups", [])
        }
        yield Resource(
            type="ec2/launch-template",
            id=template_id,
            arn=scope.arn("ec2", f"launch-template/{template_id}"),
            region=scope.region,
            name=names[template_id],
            config={
                "images": sorted({d["ImageId"] for d in used if d.get("ImageId")}),
                "instance_types": sorted({d["InstanceType"] for d in used if "InstanceType" in d}),
                "security_groups": sorted(groups),
                "snapshots": _backing_snapshots(m for d in used for m in d.get(_MAPPINGS, [])),
            },
            observed={"versions": sorted(by_number)},
            unknown=("tags",),
        )
