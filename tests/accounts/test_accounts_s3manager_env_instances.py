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


def test_per_instance_bucket_name_warns_and_is_not_applied():
    env = {"S3_1_NAME": "one", **keys("S3_1_"), "S3_1_BUCKET_NAME": "only-this"}
    report = parse_s3manager_env(env)
    assert report.warnings == (
        "S3_1_BUCKET_NAME is ignored: s3manager has no per-instance bucket name; "
        "BUCKET_NAME (unnumbered) applies to every role",
    )
    assert "allowed_buckets" not in report.roles[0]


def test_unknown_instance_variable_warns_by_name_only():
    env = {"S3_1_NAME": "one", **keys("S3_1_"), "S3_1_SECRET_KEY": "typo-secret-value-77"}
    report = parse_s3manager_env(env)
    assert report.warnings == ("S3_1_SECRET_KEY is ignored: s3manager has no per-instance setting SECRET_KEY",)
    assert "typo-secret-value-77" not in str(report)


def test_variables_of_unread_instances_warn():
    env = {"S3_1_NAME": "one", **keys("S3_1_"), "S3_3_NAME": "three", "S3_3_ENDPOINT": "minio:9000"}
    report = parse_s3manager_env(env)
    assert names(report) == ["one"]
    assert report.warnings == tuple(
        f"S3_3_{suffix} is ignored: instance S3_3_* is not read because S3_3_NAME is unset or an earlier "
        "instance in the S3_1_, S3_2_, ... sequence is missing"
        for suffix in ("ENDPOINT", "NAME")
    )


def test_numbered_variables_beside_unnumbered_instance_warn():
    # Without S3_1_NAME s3manager reads the unnumbered variables, so S3_1_* keys are dead.
    report = parse_s3manager_env({**keys(""), "S3_1_ENDPOINT": "minio:9000", "S3_1_REGION": ""})
    assert names(report) == ["Default"]
    assert report.warnings == (
        "S3_1_ENDPOINT is ignored: instance S3_1_* is not read because S3_1_NAME is unset or an earlier "
        "instance in the S3_1_, S3_2_, ... sequence is missing",
    )


def test_read_instance_variables_do_not_warn():
    env = {"S3_1_NAME": "one", **keys("S3_1_"), "S3_1_REGION": "eu-west-1", "S3_2_NAME": "two", **keys("S3_2_")}
    assert parse_s3manager_env(env).warnings == ()


def test_existing_long_env_name_is_preserved():
    report = parse_s3manager_env({"S3_1_NAME": "r" * 300, **keys("S3_1_")})
    assert not report.errors
    assert names(report) == ["r" * 300]
