"""Each rule is tested for what it must report and, as importantly, what it must leave alone."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

import pytest
from builders import NOW, interface, resource, security_group, snapshot, tcp

from aws_resource_audit.analysis.findings import Confidence, Finding
from aws_resource_audit.analysis.rules import analyse
from aws_resource_audit.config import Config, Prices, RequiredTag, TagPolicy
from aws_resource_audit.model import Manager, Resource, Snapshot, Status

TAGGED = {"Owner": "platform"}


def days_ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()


def found(snap: Snapshot, rule: str, config: Config | None = None, **kwargs) -> list[Finding]:
    return [f for f in analyse(snap, config or Config(), **kwargs).findings if f.rule == rule]


def volume(id_: str = "vol-1", state: str = "available", age: int = 100, **kwargs) -> Resource:
    kwargs.setdefault("tags", TAGGED)
    return resource(
        "ec2/volume",
        id_,
        config={"size_gib": 100, "volume_type": "gp3"},
        observed={"state": state, "created_at": days_ago(age), "attached_to": []},
        **kwargs,
    )


def instance(state: str, reason: str | None = None, **kwargs) -> Resource:
    return resource(
        "ec2/instance",
        "i-1",
        observed={"state": state, "state_reason": reason, "volumes": ["vol-1"]},
        **kwargs,
    )


# --- Instances and volumes


def test_instance_stopped_long_ago_is_reported_with_its_age_and_storage():
    stopped = instance("stopped", "User initiated (2026-04-22 12:00:00 GMT)")
    (finding,) = found(snapshot(stopped, volume(state="in-use")), "instance-stopped")
    assert finding.evidence[0] == "Stopped for 40 days, since 2026-04-22"
    assert "100 GiB" in finding.evidence[1]
    assert finding.confidence is Confidence.MEDIUM


def test_recently_stopped_instance_is_left_alone():
    stopped = instance("stopped", "User initiated (2026-05-30 12:00:00 GMT)")
    assert found(snapshot(stopped), "instance-stopped") == []


def test_instance_without_a_stop_time_is_reported_with_low_confidence():
    (finding,) = found(snapshot(instance("stopped", "")), "instance-stopped")
    assert finding.confidence is Confidence.LOW


def test_stopped_instance_in_a_warm_pool_is_left_alone():
    pooled = instance(
        "stopped",
        "User initiated (2025-01-01 00:00:00 GMT)",
        managed_by=Manager("auto-scaling-group", "web"),
    )
    assert found(snapshot(pooled), "instance-stopped") == []


def test_unattached_volume_does_not_claim_to_know_when_it_was_detached():
    (finding,) = found(snapshot(volume()), "volume-unattached")
    assert "Created 100 days ago; AWS does not record when it was last attached" in finding.evidence
    assert finding.confidence is Confidence.MEDIUM


def test_volume_unattached_in_the_baseline_too_is_reported_with_high_confidence():
    baseline = snapshot(volume(), captured_at=NOW - timedelta(days=30))
    (finding,) = found(snapshot(volume()), "volume-unattached", baseline=baseline)
    assert finding.confidence is Confidence.HIGH
    assert any("2026-05-02" in e for e in finding.evidence)


def test_a_baseline_from_the_same_day_adds_no_confidence():
    baseline = snapshot(volume(), captured_at=NOW - timedelta(hours=2))
    (finding,) = found(snapshot(volume()), "volume-unattached", baseline=baseline)
    assert finding.confidence is Confidence.MEDIUM


def test_a_weekly_job_that_starts_a_minute_early_still_counts_as_a_week():
    baseline = snapshot(volume(), captured_at=NOW - timedelta(days=7, minutes=-1))
    (finding,) = found(snapshot(volume()), "volume-unattached", baseline=baseline)
    assert finding.confidence is Confidence.HIGH


def test_volume_attached_in_the_baseline_gains_no_confidence():
    baseline = snapshot(volume(state="in-use"), captured_at=NOW - timedelta(days=30))
    (finding,) = found(snapshot(volume()), "volume-unattached", baseline=baseline)
    assert finding.confidence is Confidence.MEDIUM


def test_new_and_attached_volumes_are_left_alone():
    snap = snapshot(volume("vol-new", age=2), volume("vol-used", state="in-use"))
    assert found(snap, "volume-unattached") == []


def test_kubernetes_volume_is_low_confidence():
    claim = volume(tags={**TAGGED, "kubernetes.io/created-for/pvc/name": "data-postgres-0"})
    (finding,) = found(snapshot(claim), "volume-unattached")
    assert finding.confidence is Confidence.LOW


# --- Security groups


def test_group_on_an_interface_is_in_use():
    snap = snapshot(security_group("sg-1"), interface("eni-1", "sg-1"))
    assert found(snap, "security-group-unused") == []


def test_group_named_by_a_rule_of_a_group_in_use_is_in_use():
    """Deleting sg-bastion would fail, and its members may come and go."""
    snap = snapshot(
        security_group("sg-app", [tcp(22, "sg-bastion")]),
        security_group("sg-bastion", [tcp(22, "sg-vpn")]),
        security_group("sg-vpn"),
        interface("eni-1", "sg-app"),
    )
    assert found(snap, "security-group-unused") == []


def test_unused_groups_that_only_name_each_other_are_reported_with_low_confidence():
    snap = snapshot(
        security_group("sg-a", [tcp(80, "sg-b")]),
        security_group("sg-b", [tcp(80, "sg-a")]),
        security_group("sg-used"),
        interface("eni-1", "sg-used"),
    )
    findings = found(snap, "security-group-unused")
    assert {f.subject.id for f in findings} == {"sg-a", "sg-b"}
    assert {f.confidence for f in findings} == {Confidence.LOW}


def test_a_group_that_names_itself_is_still_unused():
    (finding,) = found(
        snapshot(security_group("sg-1", [tcp(5432, "sg-1")])), "security-group-unused"
    )
    assert finding.confidence is Confidence.MEDIUM


@pytest.mark.parametrize(
    "type_", ["ec2/launch-template", "lambda/function", "rds/db-instance", "elb/load-balancer"]
)
def test_group_named_by_something_without_an_interface_is_in_use(type_):
    user = resource(
        type_,
        "x",
        config={"security_groups": ["sg-1"], "listeners": [], "snapshots": []},
        observed={"log_group": "x"},
    )
    assert found(snapshot(security_group("sg-1"), user), "security-group-unused") == []


def test_group_that_a_launch_template_gives_by_name_is_in_use():
    template = launch_template(config={"security_groups": ["legacy"], "snapshots": []})
    groups = [
        security_group("sg-1", [tcp(80, "sg-2")], name="legacy"),
        security_group("sg-2", name="source"),
    ]
    assert found(snapshot(*groups, template), "security-group-unused") == []


def test_default_group_is_not_reported():
    default = security_group("sg-1", name="default", managed_by=Manager("aws-default", ""))
    analysis = analyse(snapshot(default), Config())
    assert analysis.findings == []


def test_groups_are_not_judged_when_interfaces_could_not_be_listed():
    snap = snapshot(
        security_group("sg-1"),
        broken={("ec2/network-interface", "us-east-1"): Status.FAILED},
    )
    analysis = analyse(snap, Config(tags=TagPolicy(exempt=("*",))))
    assert analysis.findings == []
    reasons = {n.check: n.reason for n in analysis.not_evaluated}
    assert (
        "ec2/network-interface was not listed (access-denied)" in reasons["security-group-unused"]
    )


def test_a_failed_region_does_not_stop_the_rule_in_another():
    snap = snapshot(
        security_group("sg-east"),
        security_group("sg-west", region="us-west-2"),
        regions=("us-east-1", "us-west-2"),
        broken={("ec2/network-interface", "us-east-1"): Status.PARTIAL},
    )
    (finding,) = found(snap, "security-group-unused")
    assert finding.subject.id == "sg-west"


# --- Snapshots


def ebs_snapshot(age: int = 400, description: str = "", **kwargs) -> Resource:
    source = kwargs.pop("source", "vol-1")
    return resource(
        "ec2/snapshot",
        "snap-1",
        config={"volume_id": source, "volume_size_gib": 100, "description": description},
        observed={"created_at": days_ago(age)},
        **kwargs,
    )


MADE_FOR_IMAGE = "Created by CreateImage(i-0123456789abcdef0) for ami-0aaaaaaaaaaaaaaaa"


def image(*snapshots: str, **kwargs) -> Resource:
    config = {"snapshots": list(snapshots)}
    return resource("ec2/image", "ami-0aaaaaaaaaaaaaaaa", config=config, **kwargs)


def snapshot_findings(*resources: Resource, **kwargs) -> list[Finding]:
    findings = analyse(snapshot(*resources, **kwargs), Config()).findings
    return [f for f in findings if f.rule.startswith("snapshot-")]


def test_snapshot_behind_an_image_is_left_alone_however_old():
    assert snapshot_findings(ebs_snapshot(age=2000), image("snap-1")) == []


def test_snapshot_whose_image_was_deregistered_is_orphaned_even_when_new():
    orphan = ebs_snapshot(age=1, description=MADE_FOR_IMAGE)
    (finding,) = snapshot_findings(orphan, volume(state="in-use"))
    assert (finding.rule, finding.confidence) == ("snapshot-orphaned", Confidence.HIGH)


def test_without_its_volume_a_snapshot_could_be_from_another_region():
    """AWS documents a copy's source volume as arbitrary, so a real-looking ID proves nothing."""
    orphan = ebs_snapshot(age=1, description=MADE_FOR_IMAGE)
    (finding,) = snapshot_findings(orphan)
    assert (finding.rule, finding.confidence) == ("snapshot-orphaned", Confidence.MEDIUM)

    regions, broken = ("us-east-1", "us-west-2"), {("ec2/image", "us-west-2"): Status.FAILED}
    analysis = analyse(snapshot(orphan, regions=regions, broken=broken), POLICY)
    assert [f for f in analysis.findings if f.rule.startswith("snapshot-")] == []
    (unanswered,) = [n for n in analysis.not_evaluated if n.subject]
    assert "not fully listed in us-west-2" in unanswered.reason


def test_snapshot_copied_for_an_image_is_recognised():
    """It has no source volume, like any other copy, so the image could be in another region."""
    copied = "Copied for DestinationAmi ami-0bbbbbbbbbbbbbbbb from SourceAmi ami-0ccc for Source"
    (finding,) = snapshot_findings(ebs_snapshot(description=copied, source="vol-ffffffff"))
    assert (finding.rule, finding.confidence) == ("snapshot-orphaned", Confidence.MEDIUM)
    assert "none of the audited regions" in finding.evidence[0]


# What the console writes, and what a script leaves when it keeps the original description.
COPY_DESCRIPTIONS = [
    f"[Copied snap-0123456789abcdef0 from us-east-1] {MADE_FOR_IMAGE}",
    MADE_FOR_IMAGE,
]


@pytest.mark.parametrize("description", COPY_DESCRIPTIONS)
def test_a_copy_kept_in_another_region_is_not_orphaned(description):
    """Typically a disaster recovery copy, whose image is alive where it was made."""
    copy = ebs_snapshot(age=30, description=description, source="vol-ffffffff")
    assert snapshot_findings(copy) == []


@pytest.mark.parametrize("description", COPY_DESCRIPTIONS)
def test_an_old_copy_is_reported_as_a_copy(description):
    (finding,) = snapshot_findings(ebs_snapshot(description=description, source="vol-ffffffff"))
    assert (finding.rule, finding.confidence) == ("snapshot-old", Confidence.LOW)
    assert any("copy of another snapshot" in e for e in finding.evidence)
    assert "disaster recovery" in finding.next_step


def test_an_image_is_looked_up_in_every_audited_region():
    elsewhere = image("snap-0", region="us-west-2")
    copy = ebs_snapshot(age=30, description=MADE_FOR_IMAGE)
    assert snapshot_findings(copy, elsewhere, regions=("us-east-1", "us-west-2")) == []


def test_a_description_that_only_mentions_an_image_proves_nothing():
    note = ebs_snapshot(age=30, description=f"Do not delete. {MADE_FOR_IMAGE}")
    assert snapshot_findings(note) == []


def test_old_snapshot_of_a_deleted_volume_warns_that_it_may_be_the_last_copy():
    (finding,) = snapshot_findings(ebs_snapshot())
    assert finding.confidence is Confidence.LOW
    assert any("may be the last copy" in e for e in finding.evidence)


def test_copied_snapshot_is_not_said_to_have_lost_its_volume():
    for copy in (
        ebs_snapshot(source="vol-ffffffff"),
        ebs_snapshot(description="[Copied snap-0123456789abcdef0 from us-west-2] nightly"),
    ):
        (finding,) = snapshot_findings(copy)
        assert not any("no longer exists" in e for e in finding.evidence)


def launch_template(**kwargs) -> Resource:
    kwargs.setdefault("config", {"snapshots": ["snap-1"], "security_groups": []})
    return resource("ec2/launch-template", "lt-1", **kwargs)


@pytest.mark.parametrize("description", ["seed data", MADE_FOR_IMAGE])
def test_snapshot_that_a_launch_template_needs_is_left_alone(description):
    """Without it every launch from the template fails."""
    assert snapshot_findings(ebs_snapshot(description=description), launch_template()) == []


def test_snapshots_are_not_judged_when_launch_templates_are_unread():
    unlisted = snapshot(
        ebs_snapshot(), broken={("ec2/launch-template", "us-east-1"): Status.FAILED}
    )
    # As in a snapshot file from before the audit read this.
    unrecorded = snapshot(
        ebs_snapshot(), launch_template(config={"security_groups": []}, unknown=("snapshots",))
    )
    for snap in (unlisted, unrecorded):
        analysis = analyse(snap, Config())
        assert [f for f in analysis.findings if f.rule.startswith("snapshot-")] == []
        assert "snapshot-old, snapshot-orphaned" in {n.check for n in analysis.not_evaluated}


def test_snapshot_from_a_backup_policy_is_left_alone():
    managed = ebs_snapshot(managed_by=Manager("lifecycle-policy", "policy-1"))
    assert snapshot_findings(managed) == []


# --- Load balancers, target groups and gateways


def balancer(*listeners: list[str]) -> Resource:
    """A balancer with one listener for each list of default actions."""
    found = [
        {"port": port, "protocol": "HTTP", "default_actions": actions}
        for port, actions in enumerate(listeners, 80)
    ]
    return resource("elb/load-balancer", "web", config={"listeners": found, "security_groups": []})


def target_group(registered: int, lb: Resource | None = None, **kwargs) -> Resource:
    return resource(
        "elb/target-group",
        "tg",
        observed={
            "load_balancers": [lb.arn] if lb else [],
            "targets": {"registered": registered},
        },
        **kwargs,
    )


@pytest.mark.parametrize(
    "listeners",
    [
        [["forward"]],
        # The usual pair: port 80 redirects to port 443, which forwards.
        [["redirect"], ["forward"]],
        [["redirect"], ["authenticate-oidc", "forward"]],
        # A group is attached, so a rule other than the default must forward to it. The
        # Kubernetes load balancer controller sets balancers up like this.
        [["fixed-response"]],
        [],
    ],
)
def test_balancer_without_targets_is_idle(listeners):
    lb = balancer(*listeners)
    assert len(found(snapshot(lb, target_group(0, lb)), "load-balancer-idle")) == 1


def test_an_idle_balancer_that_still_answers_by_default_is_described_as_that():
    lb = balancer(["redirect"], ["fixed-response"])
    (finding,) = found(snapshot(lb, target_group(0, lb)), "load-balancer-idle")
    assert "By default it only redirects or returns a fixed response" in finding.evidence


def test_balancer_with_registered_targets_is_not_idle():
    lb = balancer(["forward"])
    assert found(snapshot(lb, target_group(2, lb)), "load-balancer-idle") == []


@pytest.mark.parametrize(
    "listeners", [[["redirect"]], [["fixed-response"]], [["redirect"], ["fixed-response"]]]
)
def test_balancer_that_only_answers_by_itself_is_not_idle(listeners):
    assert found(snapshot(balancer(*listeners)), "load-balancer-idle") == []


def test_balancer_is_not_judged_when_target_health_was_denied():
    lb = balancer(["forward"])
    group = resource(
        "elb/target-group",
        "tg",
        observed={"load_balancers": [lb.arn], "targets": None},
        unknown=("targets",),
    )
    analysis = analyse(snapshot(lb, group), Config())
    assert not [f for f in analysis.findings if f.rule == "load-balancer-idle"]
    assert [n.check for n in analysis.not_evaluated] == ["load-balancer-idle"]


def test_target_group_with_no_balancer_is_orphaned():
    assert len(found(snapshot(target_group(0)), "target-group-unattached")) == 1


def test_a_finding_says_when_the_owner_could_not_be_read():
    (finding,) = found(snapshot(target_group(0, unknown=("tags",))), "target-group-unattached")
    assert "Its tags could not be read, so another tool may own it" in finding.evidence


def nat_gateway(state: str = "available") -> Resource:
    return resource("ec2/nat-gateway", "nat-1", observed={"state": state})


def route_table(target: str) -> Resource:
    return resource(
        "ec2/route-table",
        "rtb-1",
        config={"routes": [{"destination": "0.0.0.0/0", "target": target}]},
    )


def test_nat_gateway_is_reported_only_without_a_route():
    assert len(found(snapshot(nat_gateway(), route_table("igw-1")), "nat-gateway-unrouted")) == 1
    assert found(snapshot(nat_gateway(), route_table("nat-1")), "nat-gateway-unrouted") == []


# --- Log groups


def log_group(name: str) -> Resource:
    return resource("logs/log-group", name, config={}, observed={"stored_bytes": 2**20}, name=name)


def function(name: str, group: str) -> Resource:
    return resource(
        "lambda/function", name, config={"security_groups": []}, observed={"log_group": group}
    )


def test_log_groups_of_deleted_functions_are_orphaned():
    snap = snapshot(
        log_group("/aws/lambda/gone"),
        log_group("/aws/lambda/live"),
        log_group("/aws/lambda/shared"),
        log_group("/aws/lambda/us-east-1.edge"),
        log_group("app/requests"),
        function("live", "/aws/lambda/live"),
        # A function can be told to log to a group that is not named after it.
        function("other", "/aws/lambda/shared"),
    )
    assert [f.subject.id for f in found(snap, "log-group-orphaned")] == ["/aws/lambda/gone"]


def test_the_old_log_group_of_a_function_that_logs_elsewhere_is_described_as_that():
    snap = snapshot(log_group("/aws/lambda/foo"), function("foo", "/custom/foo"))
    (finding,) = found(snap, "log-group-orphaned")
    assert finding.confidence is Confidence.LOW
    assert finding.evidence[0] == "Function foo exists, and it logs to /custom/foo instead"
    assert "outlived" not in finding.title


# --- Tags

POLICY = Config(tags=TagPolicy((RequiredTag("Owner"), RequiredTag("Environment", ("dev", "prod")))))


def tag_findings(resource_: Resource, config: Config = POLICY) -> list[Finding]:
    findings = analyse(snapshot(resource_), config).findings
    return [f for f in findings if f.category == "tagging"]


def test_untagged_and_incomplete_are_different_findings():
    (untagged,) = tag_findings(volume(state="in-use", tags={}))
    (partial,) = tag_findings(volume(state="in-use", tags={"Name": "x", "Owner": "a"}))
    assert (untagged.rule, partial.rule) == ("untagged", "tag-policy")
    assert partial.evidence == ("Required tag 'Environment' is missing",)


def test_reserved_tags_do_not_count_as_tagged():
    tags = {"aws:cloudformation:stack-id": "arn"}
    (finding,) = tag_findings(volume(state="in-use", tags=tags), Config())
    assert finding.rule == "untagged"


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        ({"owner": "a", "Environment": "dev"}, "case-sensitive"),
        ({"Owner": " ", "Environment": "dev"}, "is empty"),
        ({"Owner": "a", "Environment": "Prod"}, "is 'Prod', expected one of: dev, prod"),
    ],
)
def test_tag_policy_explains_the_violation(tags, expected):
    (finding,) = tag_findings(volume(state="in-use", tags=tags))
    assert expected in finding.evidence[0]


def test_unreadable_tags_are_not_called_missing():
    bucket = resource("s3/bucket", "b", unknown=("tags",))
    analysis = analyse(snapshot(bucket), POLICY)
    assert analysis.findings == []
    assert analysis.not_evaluated[0].check == "tag-policy"


def test_things_nobody_tags_are_exempt():
    snap = snapshot(
        interface("eni-1", "sg-1"),
        log_group("/aws/rds/instance/main/postgresql"),
        security_group("sg-1", name="default", managed_by=Manager("aws-default", "")),
    )
    assert [f for f in analyse(snap, POLICY).findings if f.category == "tagging"] == []


# --- Cost


def test_no_cost_without_a_price():
    (finding,) = found(snapshot(volume()), "volume-unattached")
    assert finding.monthly_cost is None


def test_cost_comes_from_the_configured_price():
    prices = Prices(volume_gib_month={"gp3": Decimal("0.08")})
    (finding,) = found(snapshot(volume()), "volume-unattached", Config(prices=prices))
    assert finding.monthly_cost == Decimal("8.00")


def test_stopped_instance_has_no_cost_when_one_of_its_volumes_has_no_price():
    old = instance("stopped", "User initiated (2025-01-01 00:00:00 GMT)")
    old.observed["volumes"].append("vol-2")
    magnetic = volume("vol-2", state="in-use")
    magnetic.config["volume_type"] = "standard"
    prices = Prices(volume_gib_month={"gp3": Decimal("0.08")})
    snap = snapshot(old, volume(state="in-use"), magnetic)
    (finding,) = found(snap, "instance-stopped", Config(prices=prices))
    assert finding.monthly_cost is None
