from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from builders import ACCOUNT, REGION, interface, resource, security_group, snapshot, tcp

from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import Manager, Resource, Severity, Snapshot, Status
from aws_resource_audit.normalise import rule
from aws_resource_audit.terraform.drift import REDACTED, Drift, detect
from aws_resource_audit.terraform.mapping import translate
from aws_resource_audit.terraform.state import StateResource, read_state

ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}"
ELB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}"


def managed(type_: str, sensitive: tuple[str, ...] = (), **values: Any) -> StateResource:
    return StateResource(f"{type_}.this", type_, values, frozenset(sensitive))


def group_state(ingress: Any = None, egress: Any = None, **values: Any) -> StateResource:
    return managed(
        "aws_security_group",
        id="sg-1",
        arn=f"{ARN}:security-group/sg-1",
        name="sg-1",
        description="test",
        vpc_id="vpc-1",
        ingress=ingress if ingress is not None else [],
        egress=egress if egress is not None else [],
        **values,
    )


def inline(protocol: str, from_port: int, to_port: int, **sources: Any) -> dict[str, Any]:
    empty = {
        "cidr_blocks": [],
        "ipv6_cidr_blocks": [],
        "prefix_list_ids": [],
        "security_groups": [],
        "self": False,
        "description": "",
    }
    return {
        "protocol": protocol,
        "from_port": from_port,
        "to_port": to_port,
        **empty,
        **sources,
    }


def drift(state: list[StateResource], *deployed: Resource, **kwargs: Any) -> Drift:
    return detect(state, snapshot(*deployed, **kwargs))


# --- Security groups: equal rules must compare equal however they are written


def test_inline_rules_match_the_api_form():
    state = group_state(
        ingress=[
            inline("tcp", 443, 443, cidr_blocks=["0.0.0.0/0"], ipv6_cidr_blocks=["::/0"]),
            inline("tcp", 5432, 5432, self=True, security_groups=["sg-2"]),
            inline("6", 22, 22, cidr_blocks=["10.0.0.0/8"], prefix_list_ids=["pl-1"]),
        ],
        egress=[inline("-1", 0, 0, cidr_blocks=["0.0.0.0/0"])],
    )
    deployed = security_group(
        "sg-1",
        ingress=[
            rule("tcp", 22, 22, "pl-1"),
            tcp(22, "10.0.0.0/8"),
            tcp(5432, "sg-2"),
            tcp(5432, "sg-1"),
            tcp(443, "::/0"),
            tcp(443, "0.0.0.0/0"),
        ],
        egress=[rule("-1", None, None, "0.0.0.0/0")],
    )
    result = drift([state], deployed)
    assert result.items == []
    assert result.in_sync == 1


def standalone(**values: Any) -> StateResource:
    return managed("aws_vpc_security_group_ingress_rule", security_group_id="sg-1", **values)


def test_all_three_ways_to_declare_a_rule_are_equal():
    deployed = security_group("sg-1", [tcp(22, "10.0.0.0/8")])
    old_style = managed(
        "aws_security_group_rule",
        security_group_id="sg-1",
        type="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr_blocks=["10.0.0.0/8"],
        source_security_group_id=None,
        self=False,
    )
    new_style = standalone(ip_protocol="tcp", from_port=22, to_port=22, cidr_ipv4="10.0.0.0/8")
    in_block = group_state([inline("tcp", 22, 22, cidr_blocks=["10.0.0.0/8"])])
    for state in ([in_block], [group_state(), old_style], [group_state(), new_style]):
        assert drift(state, deployed).items == [], state


def test_a_rule_added_by_hand_is_drift_even_if_a_refresh_copied_it_into_the_group():
    """The group's own attribute lists every rule AWS had at the last refresh."""
    refreshed = group_state(
        [
            inline("tcp", 8080, 8080, security_groups=["sg-2"]),
            inline("tcp", 22, 22, cidr_blocks=["0.0.0.0/0"]),
        ]
    )
    declared = standalone(
        ip_protocol="tcp", from_port=8080, to_port=8080, referenced_security_group_id="sg-2"
    )
    deployed = security_group("sg-1", [tcp(8080, "sg-2"), tcp(22, "0.0.0.0/0")])
    (item,) = drift([refreshed, declared], deployed).items
    assert item.severity is Severity.HIGH
    (detail,) = item.details
    assert detail.before is None
    assert detail.after["source"] == "0.0.0.0/0"


def test_standalone_ingress_does_not_hide_inline_egress():
    state = group_state(egress=[inline("-1", 0, 0, cidr_blocks=["0.0.0.0/0"])])
    declared = standalone(ip_protocol="tcp", from_port=22, to_port=22, cidr_ipv4="10.0.0.0/8")
    deployed = security_group(
        "sg-1", [tcp(22, "10.0.0.0/8")], [rule("-1", None, None, "10.0.0.0/8")]
    )
    (item,) = drift([state, declared], deployed).items
    assert {d.path for d in item.details} == {"egress"}


def test_rules_and_settings_without_their_parent_are_named_as_not_compared():
    rule_ = standalone(ip_protocol="tcp", from_port=22, to_port=22, cidr_ipv4="10.0.0.0/8")
    old_rule = managed(
        "aws_security_group_rule", security_group_id="sg-1", type="egress", **inline("-1", 0, 0)
    )
    block = managed("aws_s3_bucket_public_access_block", bucket="b", block_public_acls=True)
    result = drift([rule_, old_rule, block])
    assert (result.items, result.expected) == ([], 0)
    assert [n.reason for n in result.not_compared] == [
        f"{rule_.address}: its security group is in none of the given states",
        f"{old_rule.address}: its security group is in none of the given states",
        f"{block.address}: its bucket is in none of the given states",
    ]
    bucket = managed("aws_s3_bucket", bucket="b", arn="arn:aws:s3:::b", bucket_region=REGION)
    assert translate([group_state(), rule_, old_rule, bucket, block]).detached == []


def test_the_default_group_can_be_managed():
    state = managed(
        "aws_default_security_group",
        id="sg-1",
        arn=f"{ARN}:security-group/sg-1",
        name="default",
        ingress=[],
        egress=[],
    )
    deployed = security_group(
        "sg-1", [tcp(22, "0.0.0.0/0")], name="default", managed_by=Manager("aws-default", "")
    )
    assert [i.rule for i in drift([state], deployed).items] == ["drift-changed"]


# --- Tags and values


def volume_state(sensitive: tuple[str, ...] = (), **values: Any) -> StateResource:
    base = {"id": "vol-1", "arn": f"{ARN}:volume/vol-1", "size": 10, "type": "gp3"}
    return managed("aws_ebs_volume", sensitive, **{**base, **values})


def volume(**kwargs: Any) -> Resource:
    kwargs.setdefault("config", {"size_gib": 10, "volume_type": "gp3", "iops": 3000})
    return resource("ec2/volume", "vol-1", **kwargs)


def test_provider_default_tags_are_expected():
    state = volume_state(tags={"Name": "x"}, tags_all={"Name": "x", "Owner": "platform"})
    deployed = volume(tags={"Name": "x", "Owner": "platform", "aws:cloudformation:stack": "s"})
    assert drift([state], deployed).items == []


def test_a_null_setting_makes_no_claim():
    assert drift([volume_state(iops=None, throughput=None, tags=None)], volume()).items == []


def test_changed_values_are_listed_with_both_sides():
    state = volume_state(size=20, tags={"Owner": "a"}, tags_all={"Owner": "a"})
    (item,) = drift([state], volume(tags={"Owner": "b"})).items
    assert item.address == "aws_ebs_volume.this"
    assert {(d.path, d.before, d.after) for d in item.details} == {
        ("size_gib", 20, 10),
        ("tags.Owner", "a", "b"),
    }


def database_state(**values: Any) -> StateResource:
    base = {
        # Provider 5 changed "id" from the identifier to this opaque value.
        "id": "db-ABCDEFGHIJKL",
        "identifier": "main",
        "arn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:main",
        "engine_version": "16",
        "engine_version_actual": "16.4",
        "allocated_storage": 50,
        "password": "correct-horse",
    }
    return managed("aws_db_instance", **{**base, **values})


def test_database_matches_by_identifier_and_exact_engine_version():
    config = {"engine_version": "16.4", "allocated_storage_gib": 50}
    deployed = resource("rds/db-instance", "main", config=config)
    assert drift([database_state()], deployed).items == []


def test_storage_autoscaling_is_not_drift():
    deployed = resource(
        "rds/db-instance", "main", config={"engine_version": "16.4", "allocated_storage_gib": 90}
    )
    assert drift([database_state(max_allocated_storage=200)], deployed).items == []
    assert len(drift([database_state(max_allocated_storage=0)], deployed).items) == 1


def test_log_retention_of_zero_means_never_expire():
    state = managed(
        "aws_cloudwatch_log_group",
        name="app",
        arn=f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:app",
        retention_in_days=0,
    )
    deployed = resource("logs/log-group", "app", config={"retention_days": None})
    assert drift([state], deployed).items == []
    deployed.config["retention_days"] = 7
    assert len(drift([state], deployed).items) == 1


# The next two use the values that AWS provider 6 records after an apply.


def test_a_target_group_of_functions_has_no_health_check_protocol():
    state = managed(
        "aws_lb_target_group",
        arn=f"{ELB}:targetgroup/fn/1",
        name="fn",
        target_type="lambda",
        protocol=None,
        port=None,
        vpc_id=None,
        health_check=[{"enabled": False, "path": "/", "port": "", "protocol": ""}],
    )
    config = {
        "name": "fn",
        "target_type": "lambda",
        "protocol": None,
        "port": None,
        "vpc_id": None,
        "health_check_path": "/",
        "health_check_protocol": None,
    }
    deployed = resource("elb/target-group", f"{ELB}:targetgroup/fn/1", config=config)
    assert drift([state], deployed).items == []


@pytest.mark.parametrize(
    ("kind", "internal", "scheme"),
    [
        ("application", False, "internet-facing"),
        ("network", True, "internal"),
        # Terraform says "not internal", but a gateway balancer has no scheme at all.
        ("gateway", False, None),
    ],
)
def test_load_balancer_scheme(kind, internal, scheme):
    arn = f"{ELB}:loadbalancer/x/1"
    state = managed("aws_lb", arn=arn, name="x", load_balancer_type=kind, internal=internal)
    config = {"name": "x", "kind": kind, "scheme": scheme}
    assert drift([state], resource("elb/load-balancer", arn, config=config)).items == []


def test_bucket_settings_come_from_their_own_resources():
    state = [
        managed("aws_s3_bucket", bucket="b", arn="arn:aws:s3:::b", bucket_region=REGION),
        managed(
            "aws_s3_bucket_versioning",
            bucket="b",
            versioning_configuration=[{"status": "Enabled"}],
        ),
        managed("aws_s3_bucket_public_access_block", bucket="b", block_public_acls=True),
    ]
    deployed = resource(
        "s3/bucket",
        "b",
        config={"versioning": "Suspended", "public_access_block": [], "encryption": None},
    )
    (item,) = drift(state, deployed).items
    assert [d.path for d in item.details] == ["public_access_block", "versioning"]
    assert item.severity is Severity.HIGH


def test_fields_the_audit_could_not_read_are_neither_drift_nor_a_match():
    state = volume_state(tags={"Owner": "a"}, tags_all={"Owner": "a"})
    result = drift([state], volume(unknown=("tags",)))
    assert (result.items, result.in_sync) == ([], 0)
    (unread,) = result.not_compared
    assert unread.reason == "aws_ebs_volume.this: its tags could not be read"

    # What could be read is still compared.
    changed = volume_state(size=99, tags={"Owner": "a"})
    result = drift([changed], volume(unknown=("tags",)))
    assert [i.title for i in result.items] == ["Differs from Terraform in size_gib"]
    assert len(result.not_compared) == 1

    # Terraform says nothing about this one, so nothing is left open.
    result = drift([volume_state()], volume(unknown=("tags",)))
    assert (result.in_sync, result.not_compared) == (1, [])


def test_an_unread_setting_does_not_reveal_a_sensitive_name():
    state = managed(
        "aws_cloudwatch_log_group",
        ("name",),
        name="hush",
        arn=f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:hush",
        tags={"Owner": "a"},
    )
    group = resource("logs/log-group", "hush", name="hush", unknown=("tags",))
    (unread,) = drift([state], group).not_compared
    assert "hush" not in str(unread)


# --- Secrets


def test_sensitive_values_are_compared_but_not_shown():
    state = managed(
        "aws_ebs_volume",
        ("size", "tags_all"),
        id="vol-1",
        arn=f"{ARN}:volume/vol-1",
        size=20,
        tags_all={"Token": "s3cret"},
    )
    (item,) = drift([state], volume(tags={"Token": "other"})).items
    assert {(d.path, d.before, d.after) for d in item.details} == {
        ("size_gib", REDACTED, REDACTED),
        ("tags", REDACTED, REDACTED),
    }


def test_a_sensitive_rule_is_hidden_from_the_path_too():
    state = StateResource(
        "aws_security_group.this",
        "aws_security_group",
        group_state([inline("tcp", 22, 22, cidr_blocks=["203.0.113.7/32"])]).values,
        frozenset({"ingress"}),
    )
    deployed = security_group("sg-1", [tcp(22, "203.0.113.7/32", "alice at home")])
    (item,) = drift([state], deployed).items
    assert "203.0.113.7" not in repr(item.details)
    assert "alice" not in repr(item.details)


SECRET = "TOPSECRET"


@pytest.mark.parametrize(
    ("deployed_as", "state"),
    [
        (
            ("ec2/volume", "vol-1"),
            volume_state(
                sensitive=("tags", "tags_all"), tags={"Name": SECRET}, tags_all={"Name": SECRET}
            ),
        ),
        (
            ("lambda/function", SECRET),
            managed(
                "aws_lambda_function",
                ("function_name",),
                function_name=SECRET,
                arn=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{SECRET}",
                memory_size=128,
            ),
        ),
        # The ARN is the ID here. Terraform does not mark it, although it spells out the name.
        (
            ("elb/load-balancer", f"{ELB}:loadbalancer/app/{SECRET}/1"),
            managed(
                "aws_lb",
                ("name",),
                name=SECRET,
                arn=f"{ELB}:loadbalancer/app/{SECRET}/1",
                internal=True,
            ),
        ),
    ],
    ids=["name tag", "function name", "balancer name"],
)
def test_a_sensitive_name_is_not_shown_whether_missing_or_changed(deployed_as, state):
    different = {"size_gib": 99, "memory_mib": 1024, "scheme": "internet-facing", "name": SECRET}
    deployed = resource(*deployed_as, name=SECRET, tags={"Name": SECRET}, config=different)
    (missing,), (changed,) = drift([state]).items, drift([state], deployed).items
    assert (missing.rule, changed.rule) == ("drift-missing", "drift-changed")
    for item in (missing, changed):
        assert SECRET not in repr(item)
        assert item.address == f"{state.type}.this", "which still says what it is about"


# --- Missing and unmanaged


def test_a_resource_that_is_gone_is_missing():
    (item,) = drift([volume_state()]).items
    assert (item.rule, item.subject.id) == ("drift-missing", "vol-1")


@pytest.mark.parametrize(
    ("values", "kwargs", "reason"),
    [
        ({}, {"broken": {("ec2/volume", REGION): Status.FAILED}}, "could not be fully listed"),
        ({}, {"broken": {("ec2/volume", REGION): Status.PARTIAL}}, "could not be fully listed"),
        ({}, {"types": ("ec2/instance",)}, "is excluded from this audit"),
        (
            {"arn": f"arn:aws:ec2:eu-west-1:{ACCOUNT}:volume/vol-1"},
            {},
            "eu-west-1, which this audit did not read",
        ),
        (
            {"arn": "arn:aws:ec2:us-east-1:999999999999:volume/vol-1"},
            {},
            "account 999999999999",
        ),
    ],
)
def test_what_was_not_read_is_not_missing(values, kwargs, reason):
    result = drift([volume_state(**values)], **kwargs)
    assert result.items == []
    assert reason in result.not_compared[0].reason


def test_a_bucket_is_expected_in_its_own_region_and_not_the_provider_s():
    """ "region" is where the provider sends its calls. The bucket's ARN names no region."""
    bucket = managed(
        "aws_s3_bucket", bucket="b", arn="arn:aws:s3:::b", region=REGION, bucket_region="eu-west-1"
    )
    result = drift([bucket])
    assert result.items == []
    assert "it is in eu-west-1, which this audit did not read" in result.not_compared[0].reason


def test_a_bucket_whose_region_could_not_be_read_is_found_by_its_name():
    """No two buckets share a name, so this one is deployed, wherever it is."""
    state = managed("aws_s3_bucket", bucket="b", arn="arn:aws:s3:::b", bucket_region=REGION)
    found = resource("s3/bucket", "b", region="unknown", unknown=("region",))
    result = drift([state], found)
    assert (result.items, result.not_compared, result.in_sync) == ([], [], 1)


def test_region_is_inferred_when_the_rest_of_the_state_agrees():
    """Before provider 6, a NAT gateway's state did not say which region it is in."""
    gateway = managed("aws_nat_gateway", id="nat-1", subnet_id="subnet-1")
    assert drift([gateway]).items == []
    items = drift([gateway, volume_state()], volume()).items
    assert [(i.rule, i.subject.id) for i in items] == [("drift-missing", "nat-1")]


def test_a_gateway_in_a_second_region_is_not_called_missing():
    """Of the types that are compared, only the volume says where it is."""
    vpc = managed("aws_vpc", id="vpc-1", arn=f"arn:aws:ec2:eu-west-1:{ACCOUNT}:vpc/vpc-1")
    gateway = managed("aws_nat_gateway", id="nat-1")
    regions = (REGION, "eu-west-1")
    deployed = resource("ec2/nat-gateway", "nat-1", region="eu-west-1")
    result = drift([volume_state(), vpc, gateway], volume(), deployed, regions=regions)
    assert (result.items, result.not_compared, result.in_sync) == ([], [], 2)
    # Not deployed, and nothing tells which region was meant.
    result = drift([volume_state(), vpc, gateway], volume(), regions=regions)
    assert result.items == []
    assert "does not record its region" in result.not_compared[0].reason


def test_an_assigned_id_is_enough_when_the_region_was_guessed_wrong():
    gateway = managed("aws_nat_gateway", id="nat-1")
    deployed = resource("ec2/nat-gateway", "nat-1", region="eu-west-1")
    result = drift([volume_state(), gateway], volume(), deployed, regions=(REGION, "eu-west-1"))
    assert (result.items, result.in_sync) == ([], 2)


def test_a_function_of_the_same_name_in_another_region_is_a_different_one():
    arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:resize"
    state = managed("aws_lambda_function", function_name="resize", arn=arn)
    deployed = resource("lambda/function", "resize", region="eu-west-1")
    result = drift([state], deployed, regions=(REGION, "eu-west-1"))
    assert [i.rule for i in result.items] == ["drift-missing", "drift-unmanaged"]


def test_unmanaged_resources_exclude_what_someone_else_controls():
    owned_disk = resource("ec2/volume", "vol-root", observed={"attached_to": ["i-1"]})
    stray_disk = resource("ec2/volume", "vol-stray", observed={"attached_to": ["i-1"]})
    state = [
        managed(
            "aws_instance",
            id="i-1",
            arn=f"{ARN}:instance/i-1",
            root_block_device=[{"volume_id": "vol-root"}],
        ),
        # Not a type that is compared, but Terraform does manage it.
        managed("aws_spot_instance_request", id="sir-1", arn=f"{ARN}:instance/i-spot"),
        managed("aws_elb", id="old"),
        # Shares its name with a function that Terraform does not manage.
        managed("aws_iam_role", id="resize", arn=f"arn:aws:iam::{ACCOUNT}:role/resize"),
    ]
    result = drift(
        state,
        resource("ec2/instance", "i-1"),
        owned_disk,
        stray_disk,
        resource("ec2/instance", "i-asg", managed_by=Manager("auto-scaling-group", "web")),
        resource("ec2/instance", "i-cfn", managed_by=Manager("cloudformation", "stack")),
        interface("eni-1", "sg-1", attached_to="i-1"),
        security_group("sg-0", name="default", managed_by=Manager("aws-default", "")),
        resource("logs/log-group", "/aws/lambda/fn"),
        resource("elb/classic-load-balancer", "old"),
        resource("ec2/instance", "i-spot"),
        resource("lambda/function", "resize"),
        resource("ec2/instance", "i-hand"),
        # Goes with i-hand, which is already reported.
        resource("ec2/volume", "vol-hand", observed={"attached_to": ["i-hand"]}),
    )
    unmanaged = {i.subject.id for i in result.items if i.rule == "drift-unmanaged"}
    assert unmanaged == {"vol-stray", "i-hand", "eni-1", "resize"}
    assert result.unsupported == {
        "aws_elb": 1,
        "aws_iam_role": 1,
        "aws_spot_instance_request": 1,
    }


def test_a_resource_with_unread_tags_is_not_called_unmanaged():
    """Its tags could say that a cluster or a CloudFormation stack owns it."""
    owner_unread = resource("elb/target-group", "k8s-web", unknown=("tags",))
    owner_known = resource("elb/target-group", "by-hand", unknown=("targets",))
    result = drift([], owner_unread, owner_known)
    assert [(i.rule, i.subject.id) for i in result.items] == [("drift-unmanaged", "by-hand")]
    (unread,) = result.not_compared
    assert unread.subject.id == "k8s-web"
    assert "its tags could not be read, so another tool may own it" in unread.reason


# --- Reading state files


def write(tmp_path: Path, body: Any) -> Path:
    path = tmp_path / "state.json"
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


def test_show_json_reads_nested_modules_and_marks_only_real_secrets(tmp_path):
    def item(address: str, **extra: Any) -> dict[str, Any]:
        return {"address": address, "mode": "managed", "type": "aws_ebs_volume", **extra}

    body = {
        "format_version": "1.0",
        "values": {
            "root_module": {
                "resources": [
                    item(
                        "aws_ebs_volume.a",
                        values={"id": "vol-1"},
                        # "false" marks a list element that is not sensitive.
                        sensitive_values={"tags": {}, "list": [False], "tags_all": {"T": True}},
                    ),
                    {"address": "data.x.y", "mode": "data", "type": "x", "values": {}},
                    item("aws_ebs_volume.a", values={"id": "vol-0"}, deposed_key="ab12"),
                ],
                "child_modules": [
                    {
                        "child_modules": [
                            {"resources": [item('module.a["x"].module.b[0].aws_ebs_volume.c[1]')]}
                        ]
                    }
                ],
            }
        },
    }
    first, nested = read_state(write(tmp_path, body))
    assert first.sensitive == {"tags_all"}
    assert nested.address == 'module.a["x"].module.b[0].aws_ebs_volume.c[1]'


def test_v4_state_builds_addresses_for_count_and_for_each(tmp_path):
    def instance(key: Any = None, **extra: Any) -> dict[str, Any]:
        return {
            "attributes": {"id": "x"},
            **({"index_key": key} if key is not None else {}),
        } | extra

    entry = {"mode": "managed", "type": "aws_eip", "name": "ip"}
    body = {
        "version": 4,
        "resources": [
            {**entry, "instances": [instance()]},
            {**entry, "module": "module.net", "instances": [instance(0), instance(1)]},
            {**entry, "module": 'module.net["a"]', "instances": [instance("b")]},
            {**entry, "instances": [instance(deposed="ab12")]},
            {**entry, "mode": "data", "instances": [instance()]},
        ],
    }
    assert [r.address for r in read_state(write(tmp_path, body))] == [
        "aws_eip.ip",
        "module.net.aws_eip.ip[0]",
        "module.net.aws_eip.ip[1]",
        'module.net["a"].aws_eip.ip["b"]',
    ]


def test_v4_sensitive_paths_mark_their_attribute(tmp_path):
    attributes = {"id": "x", "tags": {"k": "v"}}
    path = [{"type": "get_attr", "value": "tags"}, {"type": "index", "value": {"value": "k"}}]
    instance = {"attributes": attributes, "sensitive_attributes": [path]}
    body = {
        "version": 4,
        "resources": [{"mode": "managed", "type": "aws_eip", "name": "a", "instances": [instance]}],
    }
    assert read_state(write(tmp_path, body))[0].sensitive == {"tags"}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("{not json", "not valid JSON"),
        ({"planned_values": {}, "format_version": "1.2"}, "is a plan"),
        ({"version": 3, "modules": []}, "version 3"),
        ({"encrypted_data": "AAAA", "version": 4}, "is encrypted"),
        ({"hello": 1}, "not a Terraform state"),
        ([], "not a Terraform state"),
        ({"version": 4, "resources": [{"mode": "managed"}]}, "is damaged"),
    ],
)
def test_unusable_files_are_explained(tmp_path, body, message):
    with pytest.raises(AuditError, match=message):
        read_state(write(tmp_path, body))


def test_an_empty_state_is_valid(tmp_path):
    assert read_state(write(tmp_path, {"format_version": "1.0"})) == []


def test_missing_snapshot_scope_is_part_of_the_comparison():
    """Guards the helper: an unlisted region must not count as read."""
    snap: Snapshot = snapshot(regions=(REGION,))
    assert snap.status_of("ec2/volume", "eu-west-1") is None
