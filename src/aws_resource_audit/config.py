"""Loads and validates the YAML configuration.

Unknown keys are errors. A misspelt ``suppressions`` or ``fail_on`` that was quietly ignored
would change what a CI run accepts.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import Severity

ALL_REGIONS = "all"


class ConfigError(AuditError):
    pass


@dataclass(frozen=True)
class RequiredTag:
    key: str
    allowed: tuple[str, ...] = ()


@dataclass(frozen=True)
class TagPolicy:
    required: tuple[RequiredTag, ...] = ()
    exempt: tuple[str, ...] = ("/aws/*",)

    def exempts(self, *identifiers: str) -> bool:
        return any(fnmatchcase(i, pattern) for pattern in self.exempt for i in identifiers if i)


@dataclass(frozen=True)
class Thresholds:
    stopped_instance_days: int = 14
    unattached_volume_days: int = 7
    snapshot_days: int = 180


@dataclass(frozen=True)
class Suppression:
    rule: str
    resource: str
    reason: str
    expires: date | None

    def matches(self, rule: str, identifiers: Sequence[str]) -> bool:
        return fnmatchcase(rule, self.rule) and any(
            fnmatchcase(i, self.resource) for i in identifiers if i
        )


@dataclass(frozen=True)
class Prices:
    """Unit prices the user looked up. Nothing is estimated for a price that is not here."""

    currency: str = "USD"
    volume_gib_month: Mapping[str, Decimal] = field(default_factory=dict)
    snapshot_gib_month: Decimal | None = None
    log_gib_month: Decimal | None = None
    elastic_ip_hour: Decimal | None = None
    nat_gateway_hour: Decimal | None = None
    load_balancer_hour: Decimal | None = None


@dataclass(frozen=True)
class Config:
    regions: tuple[str, ...] = ()
    exclude_types: tuple[str, ...] = ()
    tags: TagPolicy = TagPolicy()
    thresholds: Thresholds = Thresholds()
    suppressions: tuple[Suppression, ...] = ()
    prices: Prices | None = None
    fail_on: Severity | None = Severity.HIGH
    concurrency: int = 8
    max_attempts: int = 8


class _Loader(yaml.SafeLoader):
    """Refuses a repeated key. YAML would keep the last one and drop the rest without a word."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode):
                raise ConfigError(f"line {key.start_mark.line + 1}: a key must be plain text")
            if key.value in seen:
                line = key.start_mark.line + 1
                raise ConfigError(f"{key.value!r} is given twice, the second time on line {line}")
            seen.add(key.value)
        return super().construct_mapping(node, deep)


_REGION = re.compile(r"[a-z]{2,4}(-[a-z]+)+-\d")


def _mapping(value: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    unknown = sorted(str(k) for k in value if k not in allowed)
    if unknown:
        raise ConfigError(
            f"{where} has unknown key {', '.join(unknown)} (known: {', '.join(sorted(allowed))})"
        )
    return value


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return tuple(value)


def _integer(value: Any, where: str, minimum: int, maximum: int = 100_000) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ConfigError(f"{where} must be a whole number from {minimum} to {maximum}")
    return value


def _price(value: Any, where: str) -> Decimal:
    try:
        price = Decimal(str(value))
    except InvalidOperation:
        price = Decimal(-1)
    if isinstance(value, bool) or not price.is_finite() or price < 0:
        raise ConfigError(f"{where} must be a price such as 0.08")
    return price


def parse_regions(value: Any, where: str = "regions") -> tuple[str, ...]:
    names = _strings(value, where)
    for name in names:
        if name != ALL_REGIONS and not _REGION.fullmatch(name):
            raise ConfigError(f"{where}: {name!r} is not a region name")
    if ALL_REGIONS in names and len(names) > 1:
        raise ConfigError(f"{where}: use either 'all' or a list of regions")
    return names


def parse_fail_on(value: Any) -> Severity | None:
    # An unquoted "none" stays a string in YAML, but "off" becomes False. "is" keeps out 0.
    if value == "none" or value is False:
        return None
    try:
        return Severity.parse(str(value))
    except ValueError as error:
        raise ConfigError(f"fail_on: {error}, or none") from None


def _tags(value: Any) -> TagPolicy:
    body = _mapping(value, "tags", {"required", "exempt"})
    items = body.get("required", [])
    if items is None:
        items = []
    elif isinstance(items, str):
        items = [items]
    if not isinstance(items, list):
        raise ConfigError("tags.required must be a list")
    required = []
    for index, item in enumerate(items):
        where = f"tags.required[{index}]"
        entry: dict[str, Any] = (
            {"key": item} if isinstance(item, str) else _mapping(item, where, {"key", "allowed"})
        )
        if not isinstance(entry.get("key"), str) or not entry["key"].strip():
            raise ConfigError(f"{where} needs a key")
        allowed = entry.get("allowed", [])
        # YAML turns an unquoted "on" or 2024 into something that never equals a tag value.
        if not isinstance(allowed, list) or not all(isinstance(v, str) for v in allowed):
            raise ConfigError(
                f"{where}.allowed must be a list of strings; quote numbers and on/off"
            )
        required.append(RequiredTag(entry["key"], tuple(allowed)))
    exempt = _strings(body["exempt"], "tags.exempt") if "exempt" in body else TagPolicy.exempt
    return TagPolicy(tuple(required), exempt)


def _suppressions(value: Any) -> tuple[Suppression, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConfigError("suppressions must be a list")
    found = []
    for index, item in enumerate(value):
        where = f"suppressions[{index}]"
        body = _mapping(item, where, {"rule", "resource", "reason", "expires"})
        for key in ("rule", "resource", "reason"):
            if not isinstance(body.get(key), str) or not body[key].strip():
                raise ConfigError(f"{where} needs a {key}")
        expires = body.get("expires")
        # A datetime is a date too, but the two cannot be compared.
        is_day = isinstance(expires, date) and not isinstance(expires, datetime)
        if expires != "never" and not is_day:
            raise ConfigError(f"{where} needs expires: a date such as 2027-03-31, or never")
        found.append(
            Suppression(
                body["rule"],
                body["resource"],
                body["reason"].strip(),
                expires if isinstance(expires, date) else None,
            )
        )
    return tuple(found)


def _prices(value: Any) -> Prices | None:
    if value is None:
        return None
    flat = {
        "snapshot_gib_month",
        "log_gib_month",
        "elastic_ip_hour",
        "nat_gateway_hour",
        "load_balancer_hour",
    }
    body = _mapping(value, "prices", flat | {"currency", "volume_gib_month"})
    volumes = body.get("volume_gib_month", {})
    if not isinstance(volumes, dict):
        raise ConfigError("prices.volume_gib_month must map a volume type to a price")
    return Prices(
        currency=str(body.get("currency", "USD")),
        volume_gib_month={
            str(k): _price(v, f"prices.volume_gib_month.{k}") for k, v in volumes.items()
        },
        **{key: _price(body[key], f"prices.{key}") for key in flat if key in body},
    )


def parse(text: str, known_types: Sequence[str]) -> Config:
    try:
        raw = yaml.load(text, _Loader)  # noqa: S506, a SafeLoader with one more check
    except yaml.YAMLError as error:
        raise ConfigError(f"not valid YAML: {error}") from error
    body = _mapping(
        raw,
        "configuration",
        {
            "regions",
            "exclude_types",
            "tags",
            "thresholds",
            "suppressions",
            "prices",
            "fail_on",
            "concurrency",
            "max_attempts",
        },
    )
    excluded = _strings(body.get("exclude_types"), "exclude_types")
    for name in excluded:
        if name not in known_types:
            raise ConfigError(f"exclude_types: unknown type {name!r} ({', '.join(known_types)})")
    names = {"stopped_instance_days", "unattached_volume_days", "snapshot_days"}
    thresholds = _mapping(body.get("thresholds"), "thresholds", names)
    return Config(
        regions=parse_regions(body.get("regions")),
        exclude_types=excluded,
        tags=_tags(body.get("tags")),
        thresholds=Thresholds(
            **{k: _integer(v, f"thresholds.{k}", 0) for k, v in thresholds.items()}
        ),
        suppressions=_suppressions(body.get("suppressions")),
        prices=_prices(body.get("prices")),
        fail_on=parse_fail_on(body.get("fail_on", "high")),
        concurrency=_integer(body.get("concurrency", 8), "concurrency", 1, 64),
        max_attempts=_integer(body.get("max_attempts", 8), "max_attempts", 1, 20),
    )


def load(path: Path, known_types: Sequence[str]) -> Config:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror}") from error
    except UnicodeDecodeError as error:
        raise ConfigError(f"{path} is not a UTF-8 text file") from error
    try:
        return parse(text, known_types)
    except ConfigError as error:
        raise ConfigError(f"{path}: {error}") from error
