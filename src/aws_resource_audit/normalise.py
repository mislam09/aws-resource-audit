"""Canonical forms, so that equal configurations compare equal wherever they were read from.

AWS and Terraform describe the same thing differently: rule order, "-1" against "all",
ports 0-0 against no ports, a self-reference as a flag or as the group's own ID. Collectors
and the Terraform mapping both go through this module.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

_PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6", "all": "-1"}
ANYWHERE = frozenset({"0.0.0.0/0", "::/0"})


def timestamp(value: datetime | str | None) -> str | None:
    if value is None:
        return None
    moment = datetime.fromisoformat(value) if isinstance(value, str) else value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def aws_tags(pairs: Iterable[Mapping[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in sorted(pairs or [], key=lambda t: t["Key"])}


def user_tags(tags: Mapping[str, str]) -> dict[str, str]:
    """Drop the reserved ``aws:`` tags, which AWS adds and nobody can edit."""
    return {k: v for k, v in tags.items() if not k.startswith("aws:")}


def role_name(arn_or_name: str | None) -> str | None:
    return arn_or_name.rsplit("/", 1)[-1] if arn_or_name else None


_GUARDS = {
    "BlockPublicAcls": "block_public_acls",
    "BlockPublicPolicy": "block_public_policy",
    "IgnorePublicAcls": "ignore_public_acls",
    "RestrictPublicBuckets": "restrict_public_buckets",
}


def public_access_guards(settings: Mapping[str, Any]) -> list[str]:
    """The S3 public access guards that are on, from either the API's names or Terraform's."""
    return [name for key, name in _GUARDS.items() if settings.get(key) or settings.get(name)]


def cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def rule(
    protocol: Any, from_port: Any, to_port: Any, source: str, description: str | None = ""
) -> dict[str, Any]:
    """One security group permission for exactly one source."""
    name = str(protocol).lower()
    name = _PROTOCOL_NUMBERS.get(name, name)
    if name == "-1":
        from_port = to_port = None
    elif from_port is not None and to_port is not None:
        from_port, to_port = int(from_port), int(to_port)
        # Both mean every port, or every ICMP type.
        if (name in ("tcp", "udp") and (from_port, to_port) == (0, 65535)) or from_port == -1:
            from_port = to_port = None
    return {
        "protocol": name,
        "from_port": from_port,
        "to_port": to_port,
        "source": source,
        "description": description or "",
    }


def rule_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Identity of a permission. The description is a comment, not part of what is allowed."""
    return (item["protocol"], item["from_port"], item["to_port"], item["source"])


def rule_text(item: Mapping[str, Any], direction: str) -> str:
    if item["protocol"] == "-1":
        what = "all traffic"
    elif item["from_port"] is None:
        what = f"{item['protocol']} all"
    elif item["from_port"] == item["to_port"]:
        what = f"{item['protocol']} {item['from_port']}"
    else:
        what = f"{item['protocol']} {item['from_port']}-{item['to_port']}"
    return f"{what} {'from' if direction == 'ingress' else 'to'} {item['source']}"


def sorted_rules(rules: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort, and merge duplicates that AWS or Terraform list under separate entries."""
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in rules:
        kept = unique.setdefault(rule_key(item), item)
        if not kept["description"] and item["description"]:
            unique[rule_key(item)] = item
    return sorted(unique.values(), key=lambda r: tuple(str(part) for part in rule_key(r)))


def aws_rules(permissions: Iterable[Mapping[str, Any]], owner_id: str) -> list[dict[str, Any]]:
    """Flatten EC2 IpPermissions into one rule per source."""
    rules = []
    for item in permissions:
        base = (item["IpProtocol"], item.get("FromPort"), item.get("ToPort"))
        for entry in item.get("IpRanges", []):
            rules.append(rule(*base, cidr(entry["CidrIp"]), entry.get("Description")))
        for entry in item.get("Ipv6Ranges", []):
            rules.append(rule(*base, cidr(entry["CidrIpv6"]), entry.get("Description")))
        for entry in item.get("PrefixListIds", []):
            rules.append(rule(*base, entry["PrefixListId"], entry.get("Description")))
        for entry in item.get("UserIdGroupPairs", []):
            group = entry.get("GroupId") or entry.get("GroupName", "")
            if entry.get("UserId", owner_id) != owner_id:
                group = f"{entry['UserId']}/{group}"
            rules.append(rule(*base, group, entry.get("Description")))
    return sorted_rules(rules)
