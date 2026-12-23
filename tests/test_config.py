from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from aws_resource_audit.aws.collect import RESOURCE_TYPES
from aws_resource_audit.config import Config, ConfigError, RequiredTag, load, parse
from aws_resource_audit.model import Severity

TYPES = ("ec2/instance", "ec2/volume")


def test_an_empty_file_is_the_default_configuration():
    assert parse("", TYPES) == Config()


def test_full_configuration():
    config = parse(
        """
        regions: [us-east-1, eu-west-1]
        exclude_types: [ec2/volume]
        tags:
          required: [Owner, {key: Environment, allowed: [dev, prod]}]
        thresholds: {unattached_volume_days: 30}
        suppressions:
          - {rule: "drift-*", resource: "*", reason: later, expires: 2027-01-31}
        prices: {currency: EUR, volume_gib_month: {gp3: 0.088}}
        fail_on: medium
        """,
        TYPES,
    )
    assert config.regions == ("us-east-1", "eu-west-1")
    assert config.tags.required[1].allowed == ("dev", "prod")
    assert config.suppressions[0].expires == date(2027, 1, 31)
    assert str(config.prices.volume_gib_month["gp3"]) == "0.088"
    assert config.fail_on is Severity.MEDIUM


def test_yaml_merge_keys_are_not_taken_for_repeats():
    text = """
    suppressions:
      - &first {rule: a, resource: x, reason: r, expires: never}
      - {<<: *first, resource: y}
    """
    assert [s.resource for s in parse(text, TYPES).suppressions] == ["x", "y"]


def test_one_required_tag_needs_no_list():
    assert parse("tags: {required: Owner}", TYPES).tags.required == (RequiredTag("Owner"),)


@pytest.mark.parametrize("text", ["fail_on: none", "fail_on: off", "fail_on: 'none'"])
def test_the_threshold_can_be_turned_off(text):
    assert parse(text, TYPES).fail_on is None


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("supressions: []", "unknown key supressions"),
        ("tags: {requried: [Owner]}", "unknown key requried"),
        ("regions: [us-east-1a]", "not a region name"),
        ("regions: [all, us-east-1]", "either 'all' or a list"),
        ("exclude_types: [ec2/volumes]", "unknown type"),
        ("fail_on: critical", "unknown severity"),
        ("thresholds: {snapshot_days: -1}", "whole number"),
        ("concurrency: 0", "from 1 to 64"),
        ("concurrency: true", "whole number"),
        ("tags: {required: [{key: A, allowed: [on]}]}", "quote numbers"),
        ("suppressions: [{rule: a, resource: b, expires: never}]", "needs a reason"),
        ("suppressions: [{rule: a, resource: b, reason: c}]", "needs expires"),
        ("suppressions: [{rule: a, resource: b, reason: c, expires: soon}]", "needs expires"),
        # YAML reads this as a moment, which cannot be compared with a day.
        (
            "suppressions: [{rule: a, resource: b, reason: c, expires: 2027-03-31 00:00:00}]",
            "needs expires",
        ),
        ("tags: {required: {key: Owner}}", "tags.required must be a list"),
        ("tags: {required: false}", "tags.required must be a list"),
        ("tags: {required: ''}", "needs a key"),
        ("tags: {required: [{key: ' '}]}", "needs a key"),
        ("tags: {required: [{key: A, allowed: off}]}", "quote numbers"),
        ("fail_on: 0", "unknown severity"),
        ("prices: {volume_gib_month: 0}", "must map"),
        ("prices: {elastic_ip_hour: cheap}", "must be a price"),
        ("prices: {elastic_ip_hour: .nan}", "must be a price"),
        ("regions: [", "not valid YAML"),
        ("fail_on: high\nregions: [us-east-1]\nfail_on: none", "'fail_on' is given twice"),
        ("? [a, b]\n: c", "line 1: a key must be plain text"),
        ("tags:\n  exempt: [a]\n  exempt: [b]", "'exempt' is given twice"),
        ("- a list", "must be a mapping"),
    ],
)
def test_mistakes_are_errors(text, message):
    with pytest.raises(ConfigError, match=message):
        parse(text, TYPES)


def test_a_file_in_another_encoding_is_an_error(tmp_path):
    path = tmp_path / "audit.yml"
    path.write_text("fail_on: high", encoding="utf-16")
    with pytest.raises(ConfigError, match=r"audit\.yml is not a UTF-8 text file"):
        load(path, TYPES)


def test_the_documented_example_is_valid():
    example = Path(__file__).parent.parent / "examples" / "aws-audit.yml"
    config = parse(example.read_text(), RESOURCE_TYPES)
    assert len(config.suppressions) == 2
    assert config.thresholds == Config().thresholds
