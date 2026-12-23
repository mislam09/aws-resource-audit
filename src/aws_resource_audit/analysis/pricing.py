"""Monthly cost of an idle resource, from prices the user supplied and nothing else."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from aws_resource_audit.config import Prices
from aws_resource_audit.model import Resource

_HOURS_PER_MONTH = 730
_GIB = 1024**3
_CENT = Decimal("0.01")


def _round(value: Decimal) -> Decimal:
    return value.quantize(_CENT, ROUND_HALF_UP)


def _hourly(price: Decimal | None) -> Decimal | None:
    return None if price is None else _round(price * _HOURS_PER_MONTH)


def _per_gib(price: Decimal | None, gib: Decimal | int | None) -> Decimal | None:
    return None if price is None or gib is None else _round(price * gib)


def is_maximum(resource: Resource) -> bool:
    """A snapshot is billed for the blocks it stores, and AWS reports only its volume's size."""
    return resource.type == "ec2/snapshot"


def monthly_cost(resource: Resource, prices: Prices | None) -> Decimal | None:
    if prices is None:
        return None
    match resource.type:
        case "ec2/volume":
            price = prices.volume_gib_month.get(resource.config["volume_type"])
            return _per_gib(price, resource.config["size_gib"])
        case "ec2/snapshot":
            return _per_gib(prices.snapshot_gib_month, resource.config["volume_size_gib"])
        case "ec2/elastic-ip":
            return _hourly(prices.elastic_ip_hour)
        case "ec2/nat-gateway":
            return _hourly(prices.nat_gateway_hour)
        case "elb/load-balancer" | "elb/classic-load-balancer":
            return _hourly(prices.load_balancer_hour)
        case "logs/log-group":
            stored = resource.observed.get("stored_bytes")
            return _per_gib(
                prices.log_gib_month, None if stored is None else Decimal(stored) / _GIB
            )
    return None
