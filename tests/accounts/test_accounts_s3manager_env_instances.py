"""s3manager's instance algorithm (spec 1.1, rows 1)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env


def keys(prefix):
    return {f"{prefix}ACCESS_KEY_ID": "AK", f"{prefix}SECRET_ACCESS_KEY": "SK-value"}


def names(report):
    return [role["name"] for role in report.roles]


def test_unnumbered_is_named_default():
    report = parse_s3manager_env(keys(""))
    assert names(report) == ["Default"]
    assert report.roles[0]["description"] == "Set by environment variables (unnumbered)"


def test_numbered_stops_at_first_gap():
    env = {"S3_1_NAME": "one", **keys("S3_1_"), "S3_2_NAME": "two", **keys("S3_2_"), "S3_4_NAME": "four"}
    report = parse_s3manager_env(env)
    assert names(report) == ["one", "two"]
    assert report.roles[1]["description"] == "Set by environment variables (S3_2_*)"
    assert report.sources == ("S3_1_*", "S3_2_*")


def test_unnumbered_then_s3_2_quirk():
    env = {**keys(""), "S3_2_NAME": "second", **keys("S3_2_")}
    assert names(parse_s3manager_env(env)) == ["Default", "second"]


def test_role_order_is_instance_order():
    env = {}
    for n, name in enumerate(["zeta", "alpha", "mid"], start=1):
        env.update({f"S3_{n}_NAME": name, **keys(f"S3_{n}_")})
    assert names(parse_s3manager_env(env)) == ["zeta", "alpha", "mid"]


@pytest.mark.parametrize(
    ("first", "second", "message"),
    [
        (
            "   ",
            None,
            "S3_1_NAME must be a role name without surrounding spaces or commas (got '   '); rename the instance",
        ),
        (
            " local",
            None,
            "S3_1_NAME must be a role name without surrounding spaces or commas (got ' local'); rename the instance",
        ),
        (
            "a,b",
            None,
            "S3_1_NAME must be a role name without surrounding spaces or commas (got 'a,b'); rename the instance",
        ),
        ("same", "same", "S3_2_NAME repeats the role name 'same'; every instance needs a unique S3_<n>_NAME"),
    ],
)
def test_name_rules_refused(first, second, message):
    env = {"S3_1_NAME": first, **keys("S3_1_")}
    if second is not None:
        env.update({"S3_2_NAME": second, **keys("S3_2_")})
    report = parse_s3manager_env(env)
    assert report.errors == (message,)
    assert report.roles == ()


def test_unnumbered_default_duplicated_by_numbered_name_refused():
    report = parse_s3manager_env({**keys(""), "S3_2_NAME": "Default", **keys("S3_2_")})
    assert report.errors == ("S3_2_NAME repeats the role name 'Default'; every instance needs a unique S3_<n>_NAME",)
