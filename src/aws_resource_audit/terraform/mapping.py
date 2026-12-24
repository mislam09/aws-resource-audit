"""Translates Terraform's AWS resources into the same normalised form the collectors produce."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from aws_resource_audit.normalise import (
    cidr,
    public_access_guards,
    role_name,
    rule,
    sorted_rules,
    user_tags,
)
from aws_resource_audit.terraform.state import StateResource


@dataclass
class Expected:
    """A deployed resource as Terraform last recorded it."""

    address: str
    type: str
    id: str
    name: str
    config: dict[str, Any]
    region: str | None
    account_id: str | None
    # Fields that Terraform marks sensitive: compared, but never shown.
    redacted: set[str] = field(default_factory=set)
    # The name or ID itself, if Terraform marks it sensitive.
    hidden: set[str] = field(default_factory=set)
    # Volumes and interfaces created along with an instance, which have no address of their own.
    owns: set[str] = field(default_factory=set)


type Values = Mapping[str, Any]


@dataclass(frozen=True)
class _Field:
    """One comparable setting: the Terraform attribute it comes from and how to normalise it."""

    attribute: str
    read: Callable[[Any], Any] = lambda value: value
    # Terraform records null for some settings it does not manage. Those are not compared.
    skip_null: bool = True


def _sorted(value: Any) -> list[Any]:
    return sorted(value or [])


def _first(value: Any) -> dict[str, Any]:
    """Terraform represents a nested block as a list of at most one object."""
    return value[0] if value else {}


def _or_none(value: Any) -> Any:
    return value or None


@dataclass(frozen=True)
class _Mapping:
    type: str
    id: str
    name: str
    fields: dict[str, _Field]


_LOAD_BALANCER = _Mapping(
    "elb/load-balancer",
    "arn",
    "name",
    {
        "name": _Field("name"),
        "kind": _Field("load_balancer_type"),
        "scheme": _Field("internal", lambda v: "internal" if v else "internet-facing"),
        "ip_address_type": _Field("ip_address_type"),
        "subnets": _Field("subnets", _sorted),
        "security_groups": _Field("security_groups", _sorted),
    },
)
_TARGET_GROUP = _Mapping(
    "elb/target-group",
    "arn",
    "name",
    {
        "name": _Field("name"),
        "protocol": _Field("protocol"),
        "port": _Field("port"),
        "vpc_id": _Field("vpc_id", _or_none),
        "target_type": _Field("target_type"),
        "health_check_path": _Field("health_check", lambda v: _first(v).get("path") or None),
        "health_check_protocol": _Field(
            "health_check", lambda v: _first(v).get("protocol") or None
        ),
    },
)
_SECURITY_GROUP = _Mapping(
    "ec2/security-group",
    "id",
    "name",
    {
        "name": _Field("name"),
        "description": _Field("description"),
        "vpc_id": _Field("vpc_id"),
    },
)

_MAPPINGS: dict[str, _Mapping] = {
    "aws_instance": _Mapping(
        "ec2/instance",
        "id",
        "",
        {
            "instance_type": _Field("instance_type"),
            "image_id": _Field("ami"),
            "availability_zone": _Field("availability_zone"),
            "subnet_id": _Field("subnet_id"),
            "key_name": _Field("key_name", _or_none),
            "iam_instance_profile": _Field("iam_instance_profile", role_name),
            "security_groups": _Field("vpc_security_group_ids", _sorted),
            "imds_tokens": _Field("metadata_options", lambda v: _first(v).get("http_tokens")),
            "detailed_monitoring": _Field("monitoring"),
            "source_dest_check": _Field("source_dest_check"),
        },
    ),
    "aws_ebs_volume": _Mapping(
        "ec2/volume",
        "id",
        "",
        {
            "size_gib": _Field("size"),
            "volume_type": _Field("type"),
            "iops": _Field("iops", _or_none),
            "throughput": _Field("throughput", _or_none),
            "encrypted": _Field("encrypted"),
            "kms_key_id": _Field("kms_key_id", _or_none),
            "availability_zone": _Field("availability_zone"),
            "snapshot_id": _Field("snapshot_id", _or_none),
        },
    ),
    "aws_default_security_group": _SECURITY_GROUP,
    "aws_eip": _Mapping("ec2/elastic-ip", "id", "", {"public_ip": _Field("public_ip")}),
    "aws_network_interface": _Mapping(
        "ec2/network-interface",
        "id",
        "",
        {
            "description": _Field("description", lambda v: v or ""),
            "subnet_id": _Field("subnet_id"),
            "security_groups": _Field("security_groups", _sorted),
            "source_dest_check": _Field("source_dest_check"),
        },
    ),
    "aws_nat_gateway": _Mapping(
        "ec2/nat-gateway",
        "id",
        "",
        {
            "connectivity_type": _Field("connectivity_type"),
            "subnet_id": _Field("subnet_id"),
        },
    ),
    "aws_security_group": _SECURITY_GROUP,
    "aws_lb": _LOAD_BALANCER,
    "aws_alb": _LOAD_BALANCER,
    "aws_lb_target_group": _TARGET_GROUP,
    "aws_alb_target_group": _TARGET_GROUP,
    "aws_db_instance": _Mapping(
        "rds/db-instance",
        # "id" is the identifier in provider 4 and an opaque resource ID from provider 5 on.
        "identifier",
        "identifier",
        {
            "engine": _Field("engine"),
            "instance_class": _Field("instance_class"),
            "allocated_storage_gib": _Field("allocated_storage"),
            "storage_type": _Field("storage_type"),
            "storage_encrypted": _Field("storage_encrypted"),
            "multi_az": _Field("multi_az"),
            "publicly_accessible": _Field("publicly_accessible"),
            "backup_retention_days": _Field("backup_retention_period"),
            "deletion_protection": _Field("deletion_protection"),
            "subnet_group": _Field("db_subnet_group_name", _or_none),
            "security_groups": _Field("vpc_security_group_ids", _sorted),
        },
    ),
    "aws_lambda_function": _Mapping(
        "lambda/function",
        "function_name",
        "function_name",
        {
            "runtime": _Field("runtime", _or_none),
            "handler": _Field("handler", _or_none),
            "role": _Field("role", role_name),
            "memory_mib": _Field("memory_size"),
            "timeout_seconds": _Field("timeout"),
            "package_type": _Field("package_type"),
            "architectures": _Field("architectures", _sorted),
            "layers": _Field("layers", _sorted),
            "code_sha256": _Field("code_sha256"),
            "subnets": _Field("vpc_config", lambda v: _sorted(_first(v).get("subnet_ids"))),
            "security_groups": _Field(
                "vpc_config", lambda v: _sorted(_first(v).get("security_group_ids"))
            ),
            "environment_names": _Field(
                "environment", lambda v: sorted(_first(v).get("variables") or {})
            ),
        },
    ),
    "aws_s3_bucket": _Mapping("s3/bucket", "bucket", "bucket", {}),
    "aws_cloudwatch_log_group": _Mapping(
        "logs/log-group",
        "name",
        "name",
        {
            # Terraform writes 0 for "never expire"; the API leaves the field out.
            "retention_days": _Field("retention_in_days", _or_none, skip_null=False),
            "kms_key_id": _Field("kms_key_id", _or_none),
            "log_group_class": _Field("log_group_class", lambda v: v or "STANDARD"),
        },
    ),
}
COMPARED_TYPES = frozenset(mapping.type for mapping in _MAPPINGS.values())


def _location(values: Values, id_: str) -> tuple[str | None, str | None]:
    """Region and account, as far as this resource's attributes reveal them."""
    # "region" on a bucket is the provider's region, which need not be where the bucket is.
    region = values.get("bucket_region") or values.get("region")
    account = values.get("owner_id")
    parts = str(values.get("arn") or "").split(":")
    if len(parts) > 5:
        region = region or parts[3]
        account = account or parts[4]
    if not region and values.get("availability_zone"):
        found = re.match(r"[a-z]{2,4}(?:-[a-z]+)+-\d", values["availability_zone"])
        region = found[0] if found else None
    return region or None, account or None


def _tags(values: Values) -> dict[str, str]:
    """``tags_all`` includes the provider's default_tags, which the resource's own tags omit."""
    tags = values.get("tags_all")
    if tags is None:
        tags = values.get("tags")
    return user_tags({k: v or "" for k, v in (tags or {}).items()})


def _expected(resource: StateResource, mapping: _Mapping) -> Expected:
    values = resource.values
    config = {}
    redacted = set()
    for name, spec in mapping.fields.items():
        if spec.attribute not in values:
            continue
        if values[spec.attribute] is None and spec.skip_null:
            continue
        config[name] = spec.read(values[spec.attribute])
        if spec.attribute in resource.sensitive:
            redacted.add(name)
    if "tags_all" in values or "tags" in values:
        config["tags"] = _tags(values)
        if resource.sensitive & {"tags", "tags_all"}:
            redacted.add("tags")
    region, account = _location(values, values[mapping.id])
    if mapping.name:
        label, named_by = values.get(mapping.name), {mapping.name}
    else:
        label = (values.get("tags_all") or values.get("tags") or {}).get("Name")
        named_by = {"tags", "tags_all"}
    hidden = {label} if resource.sensitive & named_by else set()
    if mapping.id in resource.sensitive:
        hidden.add(values[mapping.id])
    return Expected(
        address=resource.address,
        type=mapping.type,
        id=values[mapping.id],
        name=label or "",
        config=config,
        region=region,
        account_id=account,
        redacted=redacted,
        hidden={text for text in hidden if text},
    )


def _inline_rules(values: Values, direction: str) -> list[dict[str, Any]]:
    rules = []
    for item in values.get(direction) or []:
        base = (item["protocol"], item["from_port"], item["to_port"])
        note = item.get("description")
        for source in [*(item.get("cidr_blocks") or []), *(item.get("ipv6_cidr_blocks") or [])]:
            rules.append(rule(*base, cidr(source), note))
        for source in [*(item.get("prefix_list_ids") or []), *(item.get("security_groups") or [])]:
            rules.append(rule(*base, source, note))
        if item.get("self"):
            rules.append(rule(*base, values["id"], note))
    return rules


def _standalone_rules(resource: StateResource) -> tuple[str, str, list[dict[str, Any]]]:
    """(group, direction, rules) of a rule that is its own Terraform resource."""
    values = resource.values
    group = values["security_group_id"]
    if resource.type == "aws_security_group_rule":
        direction = values["type"]
        item = {**values, "security_groups": [values.get("source_security_group_id")]}
        if not values.get("source_security_group_id"):
            item["security_groups"] = []
        return group, direction, _inline_rules({"id": group, direction: [item]}, direction)
    direction = "ingress" if resource.type.endswith("ingress_rule") else "egress"
    source = (
        values.get("cidr_ipv4")
        or values.get("cidr_ipv6")
        or values.get("prefix_list_id")
        or values.get("referenced_security_group_id")
        or ""
    )
    if source == "self":
        source = group
    return (
        group,
        direction,
        [
            rule(
                values["ip_protocol"],
                values.get("from_port"),
                values.get("to_port"),
                cidr(source),
                values.get("description"),
            )
        ],
    )


_RULE_TYPES = {
    "aws_security_group_rule",
    "aws_vpc_security_group_egress_rule",
    "aws_vpc_security_group_ingress_rule",
}


def _add_rules(groups: list[tuple[Expected, StateResource]], rules: list[StateResource]) -> None:
    standalone: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    sensitive: set[tuple[str, str]] = set()
    for resource in rules:
        group, direction, found = _standalone_rules(resource)
        standalone[group, direction].extend(found)
        if resource.sensitive:
            sensitive.add((group, direction))
    for expected, resource in groups:
        for direction in ("ingress", "egress"):
            # A group's own attribute records whatever rules existed at the last refresh. When
            # rules are managed as separate resources, that would hide one added by hand.
            separate = standalone.get((expected.id, direction))
            if separate is None and resource.values.get(direction) is None:
                continue
            expected.config[direction] = sorted_rules(
                separate if separate is not None else _inline_rules(resource.values, direction)
            )
            if direction in resource.sensitive or (expected.id, direction) in sensitive:
                expected.redacted.add(direction)


def _bucket_versioning(values: Values) -> dict[str, Any]:
    status = _first(values.get("versioning_configuration")).get("status")
    return {"versioning": status} if status else {}


def _bucket_public_access(values: Values) -> dict[str, Any]:
    return {"public_access_block": public_access_guards(values)}


def _bucket_encryption(values: Values) -> dict[str, Any]:
    default = _first(_first(values.get("rule")).get("apply_server_side_encryption_by_default"))
    if not default:
        return {}
    return {
        "encryption": {
            "algorithm": default.get("sse_algorithm"),
            "kms_key_id": default.get("kms_master_key_id") or None,
        }
    }


# Since provider 4, a bucket's settings are separate resources that name the bucket.
_BUCKET_SETTINGS: dict[str, Callable[[Values], dict[str, Any]]] = {
    "aws_s3_bucket_public_access_block": _bucket_public_access,
    "aws_s3_bucket_server_side_encryption_configuration": _bucket_encryption,
    "aws_s3_bucket_versioning": _bucket_versioning,
}


def _add_bucket_settings(buckets: Iterable[Expected], settings: list[StateResource]) -> None:
    by_name = {b.id: b for b in buckets}
    for resource in settings:
        bucket = by_name.get(resource.values.get("bucket", ""))
        if bucket:
            found = _BUCKET_SETTINGS[resource.type](resource.values)
            bucket.config.update(found)
            if resource.sensitive:
                bucket.redacted.update(found)


def _owned_by_instance(values: Values) -> set[str]:
    blocks = [*(values.get("root_block_device") or []), *(values.get("ebs_block_device") or [])]
    owned = {b["volume_id"] for b in blocks if b.get("volume_id")}
    if values.get("primary_network_interface_id"):
        owned.add(values["primary_network_interface_id"])
    return owned


def _refine_database(expected: Expected, values: Values) -> None:
    # "engine_version" may be a prefix such as "16"; the provider records the full one here.
    version = values.get("engine_version_actual") or values.get("engine_version")
    if version:
        expected.config["engine_version"] = version
    if values.get("max_allocated_storage"):
        # Storage autoscaling grows the volume, and Terraform ignores that difference too.
        expected.config.pop("allocated_storage_gib", None)


@dataclass(frozen=True)
class Translation:
    expected: list[Expected]
    # AWS resource types in the state that are not compared, with how many there are.
    unsupported: dict[str, int]
    # Rules and bucket settings whose group or bucket is not in the state. They are compared as part
    # of it, so without it they are not compared at all.
    detached: list[StateResource]
    # ARNs and AWS-assigned IDs of everything in the state, compared or not.
    managed: frozenset[str]


# "i-0abc..." names one thing in all of AWS. An ID that is only a name does not: an IAM role
# and a function are often called the same.
_ASSIGNED_ID = re.compile(r"[a-z]+-[0-9a-f]{8,}|arn:.+")


def translate(state: list[StateResource]) -> Translation:
    found: list[Expected] = []
    groups: list[tuple[Expected, StateResource]] = []
    rules: list[StateResource] = []
    settings: list[StateResource] = []
    unsupported: dict[str, int] = defaultdict(int)
    for resource in state:
        if resource.type in _RULE_TYPES:
            rules.append(resource)
        elif resource.type in _BUCKET_SETTINGS:
            settings.append(resource)
        elif resource.type not in _MAPPINGS:
            if resource.type.startswith("aws_"):
                unsupported[resource.type] += 1
        elif resource.values.get(_MAPPINGS[resource.type].id):
            expected = _expected(resource, _MAPPINGS[resource.type])
            found.append(expected)
            if _MAPPINGS[resource.type] is _SECURITY_GROUP:
                groups.append((expected, resource))
            elif resource.type == "aws_instance":
                expected.owns = _owned_by_instance(resource.values)
            elif expected.config.get("kind") == "gateway":
                # Terraform records "not internal", but these have no scheme at all.
                expected.config.pop("scheme", None)
            elif resource.type == "aws_db_instance":
                _refine_database(expected, resource.values)
    buckets = [e for e in found if e.type == "s3/bucket"]
    _add_rules(groups, rules)
    _add_bucket_settings(buckets, settings)
    group_ids, bucket_names = {group.id for group, _ in groups}, {b.id for b in buckets}
    detached = [
        *(r for r in rules if r.values["security_group_id"] not in group_ids),
        *(r for r in settings if r.values.get("bucket") not in bucket_names),
    ]
    _fill_regions(found, state)
    owned = {id_ for expected in found for id_ in expected.owns}
    known = {str(r.values.get(key)) for r in state for key in ("id", "arn")}
    assigned = {id_ for id_ in known if _ASSIGNED_ID.fullmatch(id_)}
    return Translation(
        found, dict(sorted(unsupported.items())), detached, frozenset(owned | assigned)
    )


def _fill_regions(found: list[Expected], state: list[StateResource]) -> None:
    """Some types, NAT gateways among them, record no region before provider 6.

    When the rest of the state is all in one region, so are they.
    """
    regions = {e.region for e in found if e.region}
    # Types that are not compared, such as a VPC, can still show that a second region is in use.
    arns = (str(r.values.get("arn") or "").split(":") for r in state if r.type.startswith("aws_"))
    regions |= {parts[3] for parts in arns if len(parts) > 5 and parts[3]}
    if len(regions) == 1:
        (only,) = regions
        for expected in found:
            expected.region = expected.region or only
