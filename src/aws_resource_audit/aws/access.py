"""Enforces read-only access.

Every AWS call passes through a botocore hook that rejects any operation missing from
``AUDIT_OPERATIONS``. The IAM policy in ``iam/`` is generated from the same table.
"""

from __future__ import annotations

import json
from typing import Any

import botocore.session
from botocore.model import OperationModel

# (botocore service, operation) -> IAM action. Usually the names match; S3's do not.
AUDIT_OPERATIONS: dict[tuple[str, str], str] = {
    ("ec2", "DescribeAddresses"): "ec2:DescribeAddresses",
    ("ec2", "DescribeImages"): "ec2:DescribeImages",
    ("ec2", "DescribeInstances"): "ec2:DescribeInstances",
    ("ec2", "DescribeLaunchTemplateVersions"): "ec2:DescribeLaunchTemplateVersions",
    ("ec2", "DescribeNatGateways"): "ec2:DescribeNatGateways",
    ("ec2", "DescribeNetworkInterfaces"): "ec2:DescribeNetworkInterfaces",
    ("ec2", "DescribeRegions"): "ec2:DescribeRegions",
    ("ec2", "DescribeRouteTables"): "ec2:DescribeRouteTables",
    ("ec2", "DescribeSecurityGroups"): "ec2:DescribeSecurityGroups",
    ("ec2", "DescribeSnapshots"): "ec2:DescribeSnapshots",
    ("ec2", "DescribeVolumes"): "ec2:DescribeVolumes",
    ("elb", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
    ("elb", "DescribeTags"): "elasticloadbalancing:DescribeTags",
    ("elbv2", "DescribeListeners"): "elasticloadbalancing:DescribeListeners",
    ("elbv2", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
    ("elbv2", "DescribeTags"): "elasticloadbalancing:DescribeTags",
    ("elbv2", "DescribeTargetGroups"): "elasticloadbalancing:DescribeTargetGroups",
    ("elbv2", "DescribeTargetHealth"): "elasticloadbalancing:DescribeTargetHealth",
    ("lambda", "ListFunctions"): "lambda:ListFunctions",
    ("lambda", "ListTags"): "lambda:ListTags",
    ("logs", "DescribeLogGroups"): "logs:DescribeLogGroups",
    ("logs", "ListTagsForResource"): "logs:ListTagsForResource",
    ("rds", "DescribeDBInstances"): "rds:DescribeDBInstances",
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetBucketLocation"): "s3:GetBucketLocation",
    ("s3", "GetBucketTagging"): "s3:GetBucketTagging",
    ("s3", "GetBucketVersioning"): "s3:GetBucketVersioning",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("sts", "GetCallerIdentity"): "sts:GetCallerIdentity",
}

# botocore makes these itself to turn a profile, role or OIDC token into credentials. They
# create a temporary session and change nothing in the account. The role being assumed
# authorises them, so they are not part of the audit policy.
CREDENTIAL_OPERATIONS = frozenset(
    {
        ("signin", "CreateOAuth2Token"),
        ("sso", "GetRoleCredentials"),
        ("sso-oidc", "CreateToken"),
        ("sts", "AssumeRole"),
        ("sts", "AssumeRoleWithWebIdentity"),
    }
)


class ReadOnlyViolation(RuntimeError):
    """The program tried to make an AWS call outside the read-only allow-list."""


def _check_operation(**event: Any) -> None:
    model: OperationModel = event["model"]
    operation = (model.service_model.service_name, model.name)
    if operation not in AUDIT_OPERATIONS and operation not in CREDENTIAL_OPERATIONS:
        raise ReadOnlyViolation(
            f"blocked {operation[0]}:{operation[1]}, which is not on the read-only allow-list"
        )


def _check_request(**event: Any) -> None:
    """Second check, at the point where bytes would leave the machine.

    ``before-call`` is the last event that carries the operation model, but a request built
    some other way would skip it. The event name still identifies the operation here.
    """
    event_name: str = event["event_name"]
    operation = event_name.rsplit(".", 1)[-1]
    if operation not in _OPERATION_NAMES:
        raise ReadOnlyViolation(f"blocked request for {event_name}, which is not on the allow-list")


_OPERATION_NAMES = {name for _, name in AUDIT_OPERATIONS} | {n for _, n in CREDENTIAL_OPERATIONS}


def guard(session: botocore.session.Session) -> None:
    """Install the allow-list. Clients copy these hooks when the session creates them."""
    session.register("before-call", _check_operation, unique_id="read-only-operation")
    session.register("before-send", _check_request, unique_id="read-only-request")


def iam_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AwsResourceAuditReadOnly",
                "Effect": "Allow",
                "Action": sorted(set(AUDIT_OPERATIONS.values())),
                "Resource": "*",
            }
        ],
    }


def iam_policy_json() -> str:
    return json.dumps(iam_policy(), indent=2) + "\n"
