from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from inventory import seed_everything
from moto.core import set_initial_no_auth_action_count

from aws_resource_audit.aws import access
from aws_resource_audit.aws.access import AUDIT_OPERATIONS, ReadOnlyViolation, iam_policy_json
from aws_resource_audit.aws.collect import RESOURCE_TYPES, collect
from aws_resource_audit.aws.session import Clients
from aws_resource_audit.model import Status

POLICY_FILE = Path(__file__).parent.parent / "iam" / "read-only-policy.json"


def test_every_allowed_operation_is_used_and_every_used_operation_is_allowed(aws, monkeypatch):
    """The allow-list has no slack: a full audit makes exactly the calls it names."""
    seed_everything()
    made = set()
    original = access._check_operation

    def record(**event):
        made.add((event["model"].service_model.service_name, event["model"].name))
        original(**event)

    monkeypatch.setattr(access, "_check_operation", record)
    snapshot = collect(Clients(), ["all"])

    assert snapshot.gaps == []
    assert made == set(AUDIT_OPERATIONS)


def test_policy_file_matches_the_allow_list():
    assert POLICY_FILE.read_text() == iam_policy_json()


def test_policy_grants_only_describe_get_and_list():
    for statement in json.loads(POLICY_FILE.read_text())["Statement"]:
        for action in statement["Action"]:
            assert action.split(":")[1].startswith(("Describe", "Get", "List")), action


def as_auditor(monkeypatch, policy: str) -> None:
    """Switch to an IAM user that holds only this policy, and make moto enforce it."""
    iam = boto3.client("iam")
    iam.create_user(UserName="auditor")
    iam.put_user_policy(UserName="auditor", PolicyName="audit", PolicyDocument=policy)
    key = iam.create_access_key(UserName="auditor")["AccessKey"]
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", key["AccessKeyId"])
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", key["SecretAccessKey"])


# moto cannot verify the signature of Lambda requests once it enforces IAM.
ENFORCED_TYPES = [t for t in RESOURCE_TYPES if t != "lambda/function"]


def test_the_policy_is_enough_when_iam_enforces_it(aws, monkeypatch):
    seed_everything()
    as_auditor(monkeypatch, POLICY_FILE.read_text())
    audit = set_initial_no_auth_action_count(0)(collect)
    snapshot = audit(Clients(max_attempts=1), ["us-east-1"], ENFORCED_TYPES)

    assert {r.type for r in snapshot.resources} == set(ENFORCED_TYPES)
    # moto checks these two calls against invented action names. The policy has the documented
    # ones: s3:GetEncryptionConfiguration and s3:GetBucketPublicAccessBlock.
    assert {g.operation for entry in snapshot.gaps for g in entry.gaps} == {
        "GetBucketEncryption",
        "GetPublicAccessBlock",
    }


def test_an_action_missing_from_the_role_becomes_a_gap(aws, monkeypatch):
    seed_everything()
    policy = json.loads(POLICY_FILE.read_text())
    policy["Statement"][0]["Action"].remove("rds:DescribeDBInstances")
    as_auditor(monkeypatch, json.dumps(policy))
    audit = set_initial_no_auth_action_count(0)(collect)
    snapshot = audit(Clients(max_attempts=1), ["us-east-1"], ["rds/db-instance", "ec2/instance"])

    (entry,) = snapshot.gaps
    assert (entry.type, entry.status) == ("rds/db-instance", Status.FAILED)
    assert entry.gaps[0].reason == "access-denied"
    assert [r.type for r in snapshot.resources] == ["ec2/instance"]


@pytest.mark.parametrize(
    ("service", "method", "arguments"),
    [
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
        ("ec2", "create_tags", {"Resources": ["i-1"], "Tags": []}),
        ("s3", "delete_bucket", {"Bucket": "logs"}),
        # Read-only to AWS, but it returns data the audit has no reason to see.
        ("s3", "get_object", {"Bucket": "logs", "Key": "k"}),
        ("secretsmanager", "get_secret_value", {"SecretId": "s"}),
        # The name is on the list, but for CloudWatch Logs.
        ("sns", "list_tags_for_resource", {"ResourceArn": "arn:aws:sns:us-east-1:1:topic"}),
    ],
)
def test_other_operations_are_blocked_before_a_request_is_sent(aws, service, method, arguments):
    client = Clients().get(service, "us-east-1")
    with pytest.raises(ReadOnlyViolation, match="allow-list"):
        getattr(client, method)(**arguments)


def test_a_request_that_skips_the_first_check_is_still_blocked(aws):
    client = Clients().get("ec2", "us-east-1")
    client.meta.events.unregister("before-call", unique_id="read-only-operation")
    with pytest.raises(ReadOnlyViolation, match="DeleteVolume"):
        client.delete_volume(VolumeId="vol-1")


def test_assuming_a_role_from_a_profile_is_allowed(aws, tmp_path, monkeypatch):
    """botocore resolves role_arn by calling sts:AssumeRole through the guarded session."""
    config = tmp_path / "config"
    config.write_text(
        "[profile base]\naws_access_key_id = testing\naws_secret_access_key = testing\n"
        "[profile audit]\nsource_profile = base\n"
        "role_arn = arn:aws:iam::123456789012:role/auditor\nrole_session_name = ci\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    # Environment credentials would win over the profile and skip the role.
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    caller = Clients("audit").get("sts", "us-east-1").get_caller_identity()
    assert caller["Arn"].endswith("assumed-role/auditor/ci")
