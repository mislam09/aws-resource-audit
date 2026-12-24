"""Field-level differences between two normalised configurations, and how much each matters.

Used both for snapshot against snapshot and for Terraform against deployed.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from aws_resource_audit.model import Severity
from aws_resource_audit.normalise import rule_key, rule_text

_RULE_FIELDS = {"ingress", "egress"}


@dataclass(frozen=True)
class Rating:
    severity: Severity
    note: str = ""
    # The value is risky in itself, so it is worth raising on a new resource too.
    risky: bool = False


@dataclass(frozen=True)
class Difference:
    path: str
    before: Any
    after: Any
    rating: Rating = Rating(Severity.LOW)


def differences(
    type_: str,
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    skip: Collection[str] = (),
) -> list[Difference]:
    found = [
        Difference(path, old, new, rate(type_, path, old, new))
        for key in sorted(before.keys() | after.keys())
        if key not in skip
        for path, old, new in _compare(key, before.get(key), after.get(key))
    ]
    return sorted(found, key=lambda d: (-d.rating.severity, d.path, str(d.after), str(d.before)))


def _compare(path: str, before: Any, after: Any) -> Iterator[tuple[str, Any, Any]]:
    if before == after:
        return
    if path in _RULE_FIELDS:
        yield from _compare_rules(path, before or [], after or [])
    elif isinstance(before, dict) or isinstance(after, dict):
        old, new = before or {}, after or {}
        for key in sorted(old.keys() | new.keys()):
            yield from _compare(f"{path}.{key}", old.get(key), new.get(key))
    elif isinstance(before, list) and isinstance(after, list):
        removed = [item for item in before if item not in after]
        added = [item for item in after if item not in before]
        yield path, removed or None, added or None
    else:
        yield path, before, after


def _compare_rules(
    path: str, before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> Iterator[tuple[str, Any, Any]]:
    old = {rule_key(r): r for r in before}
    new = {rule_key(r): r for r in after}
    for key in old.keys() - new.keys():
        yield path, old[key], None
    for key in new.keys() - old.keys():
        yield path, None, new[key]
    for key in old.keys() & new.keys():
        if old[key]["description"] != new[key]["description"]:
            yield (
                f"{path}[{rule_text(old[key], path)}].description",
                old[key]["description"],
                new[key]["description"],
            )


def _is_internet(source: str) -> bool:
    """True for 0.0.0.0/0, and for ranges so wide that they are the same thing in halves."""
    try:
        network = ipaddress.ip_network(source)
    except ValueError:
        return False
    return not network.is_private and network.prefixlen < (8 if network.version == 4 else 16)


_WEB_PORTS = {80, 443}


def _rate_rule(direction: str, before: Any, after: Any) -> Rating:
    if direction == "egress":
        return Rating(Severity.LOW, "outbound rule removed" if after is None else "")
    if after is None:
        return Rating(Severity.LOW, "traffic that was allowed is now blocked")
    if not _is_internet(after["source"]):
        return Rating(Severity.MEDIUM, "allows a new source")
    if after["protocol"].startswith("icmp"):
        return Rating(Severity.LOW, "answers ping from the internet")
    if after["from_port"] == after["to_port"] and after["from_port"] in _WEB_PORTS:
        return Rating(Severity.MEDIUM, "open to the internet on a web port", risky=True)
    return Rating(Severity.HIGH, "open to the internet", risky=True)


_Rater = Callable[[Any, Any], Rating]
_COSMETIC = Rating(Severity.INFO)


def _when(value: Any, severity: Severity, note: str, *, risky: bool = True) -> _Rater:
    rating = Rating(severity, note, risky)
    return lambda _, after: rating if after == value else Rating(Severity.LOW)


def _always(severity: Severity, note: str = "") -> _Rater:
    return lambda *_: Rating(severity, note)


def _rate_backups(before: Any, after: Any) -> Rating:
    if not after:
        return Rating(Severity.HIGH, "automated backups are off", risky=True)
    if before and after < before:
        return Rating(Severity.MEDIUM, "backups are kept for less time")
    return Rating(Severity.LOW)


def _rate_database_state(_: Any, after: Any) -> Rating:
    broken = ("failed", "inaccessible-", "incompatible-", "restore-error", "storage-full")
    if str(after).startswith(broken):
        return Rating(Severity.HIGH, "the database needs attention")
    return Rating(Severity.LOW)


def _rate_routes(_: Any, after: Any) -> Rating:
    for route in after or []:
        if route["target"].startswith("igw-") and _is_internet(route["destination"]):
            return Rating(Severity.MEDIUM, "its subnets now route to the internet", risky=True)
    return Rating(Severity.LOW)


def _rate_public_access(before: Any, after: Any) -> Rating:
    # Lists arrive as what was lost and what was gained; a new bucket has no "before".
    if before or not after:
        # The account may have a block of its own, which is not read.
        note = "the bucket's own guards against public access are off"
        return Rating(Severity.HIGH, note, risky=True)
    return Rating(Severity.LOW)


_BY_FIELD: dict[tuple[str, str], _Rater] = {
    ("ec2/image", "public"): _when(True, Severity.HIGH, "anyone can launch this image"),
    ("ec2/instance", "iam_instance_profile"): _always(
        Severity.MEDIUM, "runs with different permissions"
    ),
    ("ec2/instance", "imds_tokens"): _when(
        "optional", Severity.MEDIUM, "metadata service v1 is allowed"
    ),
    ("ec2/route-table", "routes"): _rate_routes,
    ("elb/classic-load-balancer", "listeners"): _always(Severity.MEDIUM),
    ("elb/load-balancer", "listeners"): _always(Severity.MEDIUM),
    ("lambda/function", "role"): _always(Severity.MEDIUM, "runs with different permissions"),
    ("rds/db-instance", "backup_retention_days"): _rate_backups,
    ("rds/db-instance", "deletion_protection"): _when(
        False, Severity.MEDIUM, "deletion protection is off"
    ),
    ("rds/db-instance", "multi_az"): _when(
        False, Severity.MEDIUM, "no standby to fail over to", risky=False
    ),
    ("rds/db-instance", "publicly_accessible"): _when(True, Severity.HIGH, "has a public address"),
    ("rds/db-instance", "state"): _rate_database_state,
    ("rds/db-instance", "storage_encrypted"): _when(
        False, Severity.HIGH, "storage is not encrypted"
    ),
    ("s3/bucket", "encryption"): _always(Severity.MEDIUM),
    ("s3/bucket", "public_access_block"): _rate_public_access,
}


def rate(type_: str, path: str, before: Any, after: Any) -> Rating:
    field = path.split(".")[0].split("[")[0]
    if field in ("tags", "description", "name") or path.endswith(".description"):
        return _COSMETIC
    if field in _RULE_FIELDS:
        return _rate_rule(field, before, after)
    if (type_, field) in _BY_FIELD:
        return _BY_FIELD[type_, field](before, after)
    if type_ == "s3/bucket" and field == "versioning" and after != "Enabled":
        return Rating(Severity.MEDIUM, "overwritten objects are no longer recoverable")
    if field == "security_groups":
        return Rating(Severity.MEDIUM, "different network rules apply")
    return Rating(Severity.LOW)


def risks(type_: str, config: Mapping[str, Any], skip: Collection[str] = ()) -> list[Difference]:
    """Settings of a new resource that would be worth reporting on an existing one."""
    return [d for d in differences(type_, {}, config, skip) if d.rating.risky]
