"""When s3manager compatibility applies (spec 1.5)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env

KEYS = {"S3_1_NAME": "local", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value"}


def test_inactive_without_trigger_vars():
    report = parse_s3manager_env({"JWT_SECRET_KEY": "x", "LOG_LEVEL": "info"})
    assert report.active is False
    assert (report.roles, report.warnings, report.errors) == ((), (), ())


@pytest.mark.parametrize(
    "env",
    [
        {"ENDPOINT": "minio:9000"},
        {"REGION": "eu-central-1"},
        {"PORT": "8080"},
        {"TZ": "Europe/Berlin"},
        {"BUCKETS": "a,b"},
        {"PUBLIC_URL": "https://asm.example.com"},
        {"TIMEOUT": "10"},
        {"SSE_TYPE": "KMS", "ROOT_URL": "x"},
    ],
)
def test_generic_vars_alone_do_not_activate(env):
    report = parse_s3manager_env(env)
    assert report.active is False
    assert report.errors == () and report.warnings == ()


@pytest.mark.parametrize(
    "env",
    [
        {"S3_1_NAME": "local", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value"},
        {"ACCESS_KEY_ID": "AK"},
        {"SECRET_ACCESS_KEY": "SK-value"},
        {"USE_IAM": "true"},
    ],
)
def test_activates_on_each_trigger(env):
    assert parse_s3manager_env(env).active is True


def test_use_iam_false_does_not_activate():
    assert parse_s3manager_env({"USE_IAM": "false"}).active is False


@pytest.mark.parametrize("value", ["off", "OFF", " off "])
def test_compat_off_disables(value):
    report = parse_s3manager_env({**KEYS, "SSE_TYPE": "KMS", "S3MANAGER_COMPAT": value})
    assert report.active is False
    assert (report.roles, report.warnings, report.errors) == ((), (), ())


def test_compat_auto_is_the_default():
    assert parse_s3manager_env({**KEYS, "S3MANAGER_COMPAT": "auto"}).roles[0]["name"] == "local"
    assert parse_s3manager_env({**KEYS, "S3MANAGER_COMPAT": ""}).roles[0]["name"] == "local"


def test_compat_invalid_value_refused():
    report = parse_s3manager_env({"S3MANAGER_COMPAT": "on"})
    assert report.active is True
    assert report.roles == ()
    assert report.errors == ("S3MANAGER_COMPAT must be 'auto' or 'off' (got 'on')",)
