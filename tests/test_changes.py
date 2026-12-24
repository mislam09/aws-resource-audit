from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from itertools import pairwise
from typing import Any

import pytest
from builders import NOW, resource, security_group, snapshot, tcp

from aws_resource_audit import snapshot as snapshots
from aws_resource_audit.compare.changes import Change, Comparison, compare
from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import Manager, Resource, Severity, Snapshot, Status
from aws_resource_audit.normalise import rule

BEFORE = NOW - timedelta(days=7)
EAST, WEST = "us-east-1", "us-west-2"


def diff(before: Any, after: Any, **kwargs: Any) -> Comparison:
    if not isinstance(before, Snapshot):
        before = snapshot(*before, captured_at=BEFORE, **kwargs)
    if not isinstance(after, Snapshot):
        after = snapshot(*after, **kwargs)
    return compare(before, after)


def database(**config: Any) -> Resource:
    base = {
        "publicly_accessible": False,
        "backup_retention_days": 7,
        "deletion_protection": True,
        "storage_encrypted": True,
    }
    return resource("rds/db-instance", "main", config={**base, **config}, name="main")


def test_identical_snapshots_have_no_changes():
    items = [database(), security_group("sg-1", [tcp(443, "0.0.0.0/0")])]
    result = diff(items, items)
    assert (result.changes, result.churn, result.not_compared) == ([], [], [])


# --- Gaps must not look like deletions


@pytest.mark.parametrize("status", [Status.FAILED, Status.PARTIAL])
def test_a_region_that_failed_is_not_reported_as_deleted(status):
    before = snapshot(
        resource("ec2/instance", "i-east"),
        resource("ec2/instance", "i-west", region=WEST),
        regions=(EAST, WEST),
        captured_at=BEFORE,
    )
    after = snapshot(
        resource("ec2/instance", "i-east"),
        regions=(EAST, WEST),
        broken={("ec2/instance", WEST): status},
    )
    result = compare(before, after)
    assert result.changes == []
    (gap,) = result.not_compared
    assert gap.region == WEST
    assert "current snapshot could not read ec2/instance" in gap.reason


def test_a_region_that_recovered_is_not_reported_as_created():
    before = snapshot(broken={("ec2/instance", EAST): Status.FAILED}, captured_at=BEFORE)
    result = compare(before, snapshot(resource("ec2/instance", "i-1")))
    assert result.changes == []
    assert "baseline could not read" in result.not_compared[0].reason


def test_resources_seen_on_both_sides_of_a_partial_listing_are_still_compared():
    after = snapshot(
        database(publicly_accessible=True), broken={("rds/db-instance", EAST): Status.PARTIAL}
    )
    (change,) = compare(snapshot(database(), captured_at=BEFORE), after).changes
    assert change.severity is Severity.HIGH


def test_a_newly_audited_region_is_not_a_wave_of_new_resources():
    before = snapshot(captured_at=BEFORE)
    after = snapshot(resource("ec2/instance", "i-1", region=WEST), regions=(EAST, WEST))
    result = compare(before, after)
    assert result.changes == []
    assert [n.reason for n in result.not_compared] == ["the baseline does not cover this region"]


def test_a_bucket_is_not_deleted_when_its_region_left_the_audit():
    bucket = resource("s3/bucket", "logs", region=WEST)
    before = snapshot(bucket, regions=(EAST, WEST), captured_at=BEFORE)
    assert compare(before, snapshot(regions=(EAST,))).changes == []


def test_a_bucket_missing_from_a_complete_list_is_deleted():
    (change,) = diff([resource("s3/bucket", "logs")], []).changes
    assert (change.rule, change.severity) == ("resource-removed", Severity.HIGH)


def test_tags_that_became_unreadable_are_not_tags_removed():
    before = resource("s3/bucket", "logs", tags={"Owner": "a"}, config={"versioning": "Enabled"})
    after = replace(before, tags={}, unknown=("tags",))
    assert diff([before], [after]).changes == []


def test_a_setting_that_an_older_version_did_not_record_is_not_a_change():
    template = resource("ec2/launch-template", "lt-1", config={"images": [], "snapshots": ["s"]})
    body = json.loads(snapshots.dumps(snapshot(template, captured_at=BEFORE)))
    del body["resources"][0]["config"]["snapshots"]
    before = snapshots.loads(json.dumps(body))
    assert before.resources[0].unknown == ("snapshots",)
    assert compare(before, snapshot(template)).changes == []


# --- Which snapshot the next comparison should start from


VOLUME = ("ec2/volume", EAST)
LOGS = resource("s3/bucket", "logs")


@pytest.mark.parametrize(
    ("before", "after", "kept"),
    [
        # What the later one failed to read could change without anybody noticing.
        (snapshot(), snapshot(broken={VOLUME: Status.FAILED}), True),
        (snapshot(), snapshot(broken={VOLUME: Status.PARTIAL}), True),
        (snapshot(LOGS), snapshot(replace(LOGS, unknown=("tags",))), True),
        (
            snapshot(replace(LOGS, unknown=("tags",))),
            snapshot(replace(LOGS, unknown=("encryption", "tags"))),
            True,
        ),
        (
            snapshot(resource("ec2/volume", "vol-1"), broken={VOLUME: Status.PARTIAL}),
            snapshot(broken={VOLUME: Status.PARTIAL}),
            True,
        ),
        (
            snapshot(LOGS, broken={("s3/bucket", "global"): Status.PARTIAL}),
            snapshot(broken={("s3/bucket", "global"): Status.PARTIAL}),
            True,
        ),
        # Once it can be read, the new bucket is reported with whatever is risky about it.
        (snapshot(), snapshot(replace(LOGS, unknown=("public_access_block",))), True),
        # Without its region, nothing says yet that it belongs to this audit.
        (snapshot(), snapshot(replace(LOGS, region="unknown", unknown=("region",))), True),
        # The older one does not hold it either.
        (snapshot(broken={VOLUME: Status.FAILED}), snapshot(broken={VOLUME: Status.FAILED}), False),
        (
            snapshot(broken={VOLUME: Status.FAILED}),
            snapshot(resource("ec2/volume", "vol-1"), broken={VOLUME: Status.PARTIAL}),
            False,
        ),
        (
            snapshot(replace(LOGS, unknown=("tags",))),
            snapshot(replace(LOGS, unknown=("tags",))),
            False,
        ),
        (
            snapshot(broken={("s3/bucket", "global"): Status.FAILED}),
            snapshot(replace(LOGS, unknown=("public_access_block",))),
            False,
        ),
        (
            snapshot(broken={("s3/bucket", "global"): Status.FAILED}),
            snapshot(replace(LOGS, region="unknown", unknown=("region",))),
            False,
        ),
        # Tags do not matter to how a new resource is reported.
        (snapshot(), snapshot(replace(LOGS, unknown=("tags",))), False),
        # Deleted, although the older one did not know its region.
        (snapshot(replace(LOGS, region="unknown", unknown=("region",))), snapshot(), False),
        # The audit was told to read less, or more.
        (
            snapshot(),
            snapshot(
                replace(LOGS, region=WEST, unknown=("public_access_block",)), regions=(EAST, WEST)
            ),
            False,
        ),
        (
            snapshot(LOGS, regions=(EAST, WEST)),
            snapshot(regions=(EAST,), types=("ec2/volume",)),
            False,
        ),
        (
            snapshot(),
            snapshot(regions=(EAST, WEST), broken={(VOLUME[0], WEST): Status.FAILED}),
            False,
        ),
    ],
)
def test_the_baseline_is_kept_while_it_holds_something_the_new_snapshot_lacks(before, after, kept):
    assert compare(before, after).keep_baseline is kept


# --- Noise


def test_reserved_tags_and_observed_details_are_ignored():
    before = resource("ec2/instance", "i-1", observed={"state": "running", "public_ip": "1.1.1.1"})
    after = replace(
        before,
        observed={"state": "running", "public_ip": "2.2.2.2"},
        tags={"aws:ec2launchtemplate:version": "4"},
    )
    assert diff([before], [after]).changes == []


def test_a_database_that_is_backing_up_has_not_changed():
    before, after = database(), database()
    before.observed["state"], after.observed["state"] = "available", "backing-up"
    assert diff([before], [after]).changes == []
    after.observed["state"] = "stopped"
    assert len(diff([before], [after]).changes) == 1


@pytest.mark.parametrize(
    ("type_", "states", "severities"),
    [
        # Each state is compared with the one before it, as if a run had seen every one.
        ("ec2/instance", ["running", "stopping", "stopped"], [Severity.LOW, None]),
        ("ec2/instance", ["stopped", "pending", "running"], [Severity.LOW, None]),
        ("rds/db-instance", ["available", "stopping", "stopped"], [Severity.LOW, None]),
        ("rds/db-instance", ["stopped", "starting", "available"], [Severity.LOW, None]),
        ("rds/db-instance", ["available", "failed", "failed"], [Severity.HIGH, None]),
        (
            "rds/db-instance",
            ["modifying", "storage-full", "available"],
            [Severity.HIGH, Severity.LOW],
        ),
        ("rds/db-instance", ["available", "inaccessible-encryption-credentials"], [Severity.HIGH]),
        ("rds/db-instance", ["available", "incompatible-restore"], [Severity.HIGH]),
        ("rds/db-instance", ["creating", "backing-up", "upgrading"], [None, None]),
    ],
)
def test_a_new_state_is_reported_once_even_if_first_seen_on_the_way(type_, states, severities):
    seen = [resource(type_, "x", observed={"state": state}) for state in states]
    found = [diff([a], [b]).changes for a, b in pairwise(seen)]
    assert [changes[0].severity if changes else None for changes in found] == severities


def test_autoscaling_replacements_are_counted_not_listed():
    group = Manager("auto-scaling-group", "web")
    before = [resource("ec2/instance", f"i-{n}", managed_by=group) for n in (1, 2, 3)]
    after = [resource("ec2/instance", f"i-{n}", managed_by=group) for n in (3, 4, 5, 6)]
    result = diff(before, after)
    assert result.changes == []
    (churn,) = result.churn
    assert (churn.before, churn.after, churn.added, churn.removed) == (3, 4, 3, 2)
    assert churn.manager == "auto-scaling-group web"


def test_a_new_exposure_is_listed_even_when_a_cluster_created_it():
    cluster = Manager("kubernetes", "prod")
    web = security_group("sg-1", [tcp(443, "0.0.0.0/0")], name="web", managed_by=cluster)
    database = security_group("sg-2", [tcp(5432, "0.0.0.0/0")], name="db", managed_by=cluster)
    result = diff([], [web, database])
    assert [(c.subject.id, c.severity) for c in result.changes] == [("sg-2", Severity.HIGH)]
    (churn,) = result.churn
    assert (churn.after, churn.added) == (2, 1)


def test_unread_tags_leave_open_whether_a_new_or_missing_resource_is_churn():
    """With its tags, the same target group would only be counted."""
    unread = resource("elb/target-group", "k8s-web", unknown=("tags",))
    for before, after, verb in (([], [unread], "Added"), ([unread], [], "Removed")):
        (change,) = diff(before, after).changes
        assert change.title == (
            f"{verb}, but its tags could not be read, so another tool may have done this"
        )
    renewed = [replace(unread, id=i, arn=i, name="web") for i in ("one", "two")]
    (change,) = diff([renewed[0]], [renewed[1]]).changes
    assert change.title.startswith("Replaced one, but its tags could not be read")
    # A change to a resource is reported whoever owns it.
    (change,) = diff([unread], [replace(unread, config={"port": 80})]).changes
    assert change.title == "Changed port"


def test_a_launch_template_is_not_said_to_have_tags_that_could_not_be_read():
    """The audit never asks for them, so nothing went wrong."""
    template = resource("ec2/launch-template", "lt-1", unknown=("tags",))
    for before, after, title in (([], [template], "Added"), ([template], [], "Removed")):
        (change,) = diff(before, after).changes
        assert change.title == title


def test_a_change_to_an_autoscaling_instance_is_still_reported():
    group = Manager("auto-scaling-group", "web")
    before = resource("ec2/instance", "i-1", managed_by=group, config={"imds_tokens": "required"})
    after = replace(before, config={"imds_tokens": "optional"})
    (change,) = diff([before], [after]).changes
    assert change.severity is Severity.MEDIUM


# --- Meaning


def rules_changed(before: list[Any], after: list[Any]) -> Change:
    (change,) = diff([security_group("sg-1", before)], [security_group("sg-1", after)]).changes
    return change


def test_opening_to_the_internet_outranks_a_new_description():
    described = rules_changed([tcp(22, "10.0.0.0/8")], [tcp(22, "10.0.0.0/8", "office")])
    opened = rules_changed([tcp(22, "10.0.0.0/8")], [tcp(22, "10.0.0.0/8"), tcp(22, "0.0.0.0/0")])
    assert (described.severity, opened.severity) == (Severity.INFO, Severity.HIGH)


@pytest.mark.parametrize(
    ("added", "severity"),
    [
        (tcp(22, "0.0.0.0/0"), Severity.HIGH),
        (tcp(22, "::/0"), Severity.HIGH),
        # The internet in two halves.
        (tcp(22, "128.0.0.0/1"), Severity.HIGH),
        (rule("-1", 0, 0, "0.0.0.0/0"), Severity.HIGH),
        (rule("tcp", 0, 65535, "0.0.0.0/0"), Severity.HIGH),
        # Port 443 is inside the range, but so is everything else.
        (rule("tcp", 80, 443, "0.0.0.0/0"), Severity.HIGH),
        (tcp(443, "0.0.0.0/0"), Severity.MEDIUM),
        (tcp(22, "203.0.113.7/32"), Severity.MEDIUM),
        (rule("icmp", 8, -1, "0.0.0.0/0"), Severity.LOW),
    ],
)
def test_new_ingress_is_ranked_by_who_it_lets_in(added, severity):
    assert rules_changed([], [added]).severity is severity


def test_closing_a_rule_is_not_ranked_like_opening_one():
    assert rules_changed([tcp(22, "0.0.0.0/0")], []).severity is Severity.LOW


@pytest.mark.parametrize(
    ("field", "value", "severity"),
    [
        ("publicly_accessible", True, Severity.HIGH),
        ("backup_retention_days", 0, Severity.HIGH),
        ("backup_retention_days", 1, Severity.MEDIUM),
        ("backup_retention_days", 30, Severity.LOW),
        ("deletion_protection", False, Severity.MEDIUM),
        ("instance_class", "db.r6g.large", Severity.LOW),
    ],
)
def test_database_changes_are_ranked_by_risk(field, value, severity):
    (change,) = diff([database()], [database(**{field: value})]).changes
    assert change.severity is severity


def test_losing_a_bucket_guard_is_high_and_gaining_one_is_not():
    def bucket(*guards: str) -> Resource:
        return resource("s3/bucket", "b", config={"public_access_block": list(guards)})

    (lost,) = diff([bucket("block_public_acls")], [bucket()]).changes
    (gained,) = diff([bucket()], [bucket("block_public_acls")]).changes
    assert (lost.severity, gained.severity) == (Severity.HIGH, Severity.LOW)


def test_a_new_resource_with_a_risky_setting_is_ranked_by_that_setting():
    safe, exposed = (
        security_group("sg-1", [tcp(22, "10.0.0.0/8")]),
        security_group("sg-2", [tcp(22, "0.0.0.0/0")]),
    )
    changes = diff([], [safe, exposed]).changes
    assert [(c.subject.id, c.severity) for c in changes] == [
        ("sg-2", Severity.HIGH),
        ("sg-1", Severity.LOW),
    ]


def test_a_resource_recreated_under_the_same_name_is_one_change():
    before = resource("ec2/instance", "i-1", name="api", config={"instance_type": "t3.small"})
    after = resource("ec2/instance", "i-2", name="api", config={"instance_type": "t3.large"})
    (change,) = diff([before], [after]).changes
    assert change.rule == "resource-replaced"
    assert [d.path for d in change.details] == ["instance_type"]


@pytest.mark.parametrize(
    ("type_", "severity"),
    [
        ("rds/db-instance", Severity.HIGH),
        ("elb/classic-load-balancer", Severity.MEDIUM),
        ("logs/log-group", Severity.LOW),
        ("s3/bucket", None),
    ],
)
def test_a_resource_recreated_under_the_same_arn_is_as_bad_as_a_removed_one(type_, severity):
    """Its settings can be equal, and its data is still gone."""
    before = resource(type_, "orders", observed={"created_at": "2026-05-01T00:00:00Z"})
    after = replace(before, observed={"created_at": "2026-05-30T00:00:00Z"})
    changes = diff([before], [after]).changes
    expected = [] if severity is None else [("resource-replaced", severity)]
    assert [(c.rule, c.severity) for c in changes] == expected


def test_a_database_that_is_still_being_created_has_no_date_yet():
    before = resource("rds/db-instance", "orders", observed={"created_at": "2026-05-01T00:00:00Z"})
    creating = replace(before, observed={"created_at": None, "state": "creating"})
    (change,) = diff([before], [creating]).changes
    assert (change.rule, change.severity) == ("resource-replaced", Severity.HIGH)
    assert change.title == "Replaced by a new one of the same name"
    # Once it is up, that is not another replacement.
    assert diff([creating], [before]).changes == []


def test_ambiguous_names_are_not_paired_as_replacements():
    before = [resource("ec2/instance", f"i-{n}", name="worker") for n in (1, 2)]
    after = [resource("ec2/instance", "i-3", name="worker")]
    assert sorted(c.rule for c in diff(before, after).changes) == [
        "resource-added",
        "resource-removed",
        "resource-removed",
    ]


# --- Misuse


def test_different_accounts_cannot_be_compared():
    with pytest.raises(AuditError, match="different accounts"):
        compare(snapshot(account_id="1" * 12, captured_at=BEFORE), snapshot())


def test_swapped_arguments_are_caught():
    with pytest.raises(AuditError, match="newer than"):
        compare(snapshot(), snapshot(captured_at=BEFORE))
