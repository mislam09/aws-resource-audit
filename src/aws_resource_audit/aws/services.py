"""RDS, Lambda, S3 and CloudWatch Logs collectors."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError

from aws_resource_audit.aws import ownership
from aws_resource_audit.aws.session import Scope, error_code
from aws_resource_audit.model import Resource
from aws_resource_audit.normalise import aws_tags, role_name, timestamp


def db_instances(scope: Scope) -> Iterator[Resource]:
    for item in scope.pages("rds", "describe_db_instances", "DBInstances"):
        tags = aws_tags(item.get("TagList"))
        yield Resource(
            type="rds/db-instance",
            id=item["DBInstanceIdentifier"],
            arn=item["DBInstanceArn"],
            region=scope.region,
            name=item["DBInstanceIdentifier"],
            tags=tags,
            config={
                "engine": item["Engine"],
                "engine_version": item.get("EngineVersion"),
                "instance_class": item["DBInstanceClass"],
                "allocated_storage_gib": item.get("AllocatedStorage"),
                "max_allocated_storage_gib": item.get("MaxAllocatedStorage"),
                "storage_type": item.get("StorageType"),
                "storage_encrypted": item.get("StorageEncrypted", False),
                "multi_az": item.get("MultiAZ", False),
                "publicly_accessible": item.get("PubliclyAccessible", False),
                "backup_retention_days": item.get("BackupRetentionPeriod", 0),
                "deletion_protection": item.get("DeletionProtection", False),
                "subnet_group": item.get("DBSubnetGroup", {}).get("DBSubnetGroupName"),
                "security_groups": sorted(
                    g["VpcSecurityGroupId"] for g in item.get("VpcSecurityGroups", [])
                ),
                "cluster": item.get("DBClusterIdentifier"),
            },
            observed={
                "state": item.get("DBInstanceStatus"),
                "created_at": timestamp(item.get("InstanceCreateTime")),
            },
            managed_by=ownership.from_tags(tags),
        )


def _function(scope: Scope, item: dict[str, Any]) -> Resource:
    unknown: list[str] = []
    arn = item["FunctionArn"]
    tags = scope.read_field(
        unknown, "tags", lambda: scope.client("lambda").list_tags(Resource=arn)["Tags"]
    )
    vpc = item.get("VpcConfig") or {}
    return Resource(
        type="lambda/function",
        id=item["FunctionName"],
        arn=arn,
        region=scope.region,
        name=item["FunctionName"],
        tags=dict(sorted((tags or {}).items())),
        config={
            "runtime": item.get("Runtime"),
            "handler": item.get("Handler"),
            "role": role_name(item.get("Role")),
            "memory_mib": item.get("MemorySize"),
            "timeout_seconds": item.get("Timeout"),
            "package_type": item.get("PackageType", "Zip"),
            "architectures": sorted(item.get("Architectures") or ["x86_64"]),
            "layers": sorted(layer["Arn"] for layer in item.get("Layers", [])),
            "code_sha256": item.get("CodeSha256"),
            "subnets": sorted(vpc.get("SubnetIds", [])),
            "security_groups": sorted(vpc.get("SecurityGroupIds", [])),
            # Values are often secrets, so only the names are kept.
            "environment_names": sorted(item.get("Environment", {}).get("Variables", {})),
        },
        observed={
            "modified_at": timestamp(item.get("LastModified")),
            "log_group": item.get("LoggingConfig", {}).get("LogGroup")
            or f"/aws/lambda/{item['FunctionName']}",
        },
        managed_by=ownership.from_tags(tags or {}),
        unknown=tuple(unknown),
    )


def functions(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("lambda", "list_functions", "Functions")
    yield from _each(scope, _function, items)


# S3 reports "not configured" as an error rather than an empty answer.
_NOT_CONFIGURED = {
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchTagSet",
    "ServerSideEncryptionConfigurationNotFoundError",
}


def _or_none(call: Callable[..., Any], **kwargs: Any) -> Any:
    try:
        return call(**kwargs)
    except ClientError as error:
        if error_code(error) in _NOT_CONFIGURED:
            return None
        raise


def _encryption(found: dict[str, Any] | None) -> dict[str, Any] | None:
    if found is None:
        return None
    rule = found["ServerSideEncryptionConfiguration"]["Rules"][0]
    default = rule.get("ApplyServerSideEncryptionByDefault", {})
    return {"algorithm": default.get("SSEAlgorithm"), "kms_key_id": default.get("KMSMasterKeyID")}


def _public_access(found: dict[str, Any] | None) -> dict[str, bool]:
    block = (found or {}).get("PublicAccessBlockConfiguration", {})
    return {
        "block_public_acls": block.get("BlockPublicAcls", False),
        "block_public_policy": block.get("BlockPublicPolicy", False),
        "ignore_public_acls": block.get("IgnorePublicAcls", False),
        "restrict_public_buckets": block.get("RestrictPublicBuckets", False),
    }


def _bucket(scope: Scope, listed: dict[str, Any]) -> Resource | None:
    name = listed["Name"]
    unknown: list[str] = []
    region = listed.get("BucketRegion")
    if not region:
        # Older endpoints leave the region out. An empty location means us-east-1.
        location = scope.read_field(
            unknown, "region", lambda: scope.client("s3").get_bucket_location(Bucket=name)
        )
        region = "unknown" if location is None else location.get("LocationConstraint") or ""
        region = {"": "us-east-1", "EU": "eu-west-1"}.get(region, region)
    if region != "unknown" and region not in scope.regions:
        return None
    # A bucket must be asked through its own region; S3 redirects anything else.
    client = scope.client("s3", scope.region if region == "unknown" else region)
    tags = scope.read_field(
        unknown, "tags", lambda: _or_none(client.get_bucket_tagging, Bucket=name) or {"TagSet": []}
    )
    versioning = scope.read_field(
        unknown, "versioning", lambda: client.get_bucket_versioning(Bucket=name)
    )
    public_access = scope.read_field(
        unknown,
        "public_access_block",
        lambda: _public_access(_or_none(client.get_public_access_block, Bucket=name)),
    )
    encryption = scope.read_field(
        unknown,
        "encryption",
        lambda: _encryption(_or_none(client.get_bucket_encryption, Bucket=name)),
    )
    found_tags = aws_tags((tags or {}).get("TagSet"))
    return Resource(
        type="s3/bucket",
        id=name,
        arn=f"arn:{scope.identity.partition}:s3:::{name}",
        region=region,
        name=name,
        tags=found_tags,
        config={
            "versioning": (versioning or {}).get("Status", "Disabled") if versioning else None,
            "public_access_block": public_access,
            "encryption": encryption,
        },
        observed={"created_at": timestamp(listed.get("CreationDate"))},
        managed_by=ownership.from_tags(found_tags),
        unknown=tuple(unknown),
    )


def buckets(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("s3", "list_buckets", "Buckets", PaginationConfig={"PageSize": 1000})
    yield from (b for b in _each(scope, _bucket, items) if b is not None)


def _log_group(scope: Scope, item: dict[str, Any]) -> Resource:
    unknown: list[str] = []
    name = item["logGroupName"]
    # "arn" ends in ":*", which is right for a policy and wrong for naming the group.
    arn = item.get("logGroupArn") or item["arn"].removesuffix(":*")
    tags = scope.read_field(
        unknown,
        "tags",
        lambda: scope.client("logs").list_tags_for_resource(resourceArn=arn)["tags"],
    )
    created = item.get("creationTime")
    return Resource(
        type="logs/log-group",
        id=name,
        arn=arn,
        region=scope.region,
        name=name,
        tags=dict(sorted((tags or {}).items())),
        config={
            "retention_days": item.get("retentionInDays"),
            "kms_key_id": item.get("kmsKeyId"),
            "log_group_class": item.get("logGroupClass", "STANDARD"),
        },
        observed={
            "created_at": timestamp(datetime.fromtimestamp(created / 1000, UTC))
            if created is not None
            else None,
            "stored_bytes": item.get("storedBytes"),
        },
        managed_by=ownership.from_tags(tags or {}),
        unknown=tuple(unknown),
    )


def log_groups(scope: Scope) -> Iterator[Resource]:
    items = scope.pages("logs", "describe_log_groups", "logGroups")
    yield from _each(scope, _log_group, items)


def _each[T](
    scope: Scope,
    build: Callable[[Scope, dict[str, Any]], T],
    items: Iterator[dict[str, Any]],
) -> Iterator[T]:
    """Read details for each listed item in parallel, keeping what was listed before a failure."""
    pending = []
    failure: Exception | None = None
    try:
        for item in items:
            pending.append(scope.details.submit(build, scope, item))
    except Exception as error:
        failure = error
    for future in pending:
        yield future.result()
    if failure is not None:
        raise failure
