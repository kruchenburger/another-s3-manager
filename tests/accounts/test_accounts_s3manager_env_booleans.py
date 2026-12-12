"""Booleans accept exactly Go's ParseBool set (spec 1.4)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env

BASE = {"S3_1_NAME": "x", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value"}
TRUE = ["1", "t", "T", "TRUE", "true", "True"]
FALSE = ["0", "f", "F", "FALSE", "false", "False"]


@pytest.mark.parametrize("value", TRUE + FALSE)
def test_go_parsebool_set_accepted(value):
    report = parse_s3manager_env({**BASE, "S3_1_ENDPOINT": "minio:9000", "S3_1_USE_SSL": value})
    assert report.errors == ()
    assert report.roles[0]["use_ssl"] is (value in TRUE)


@pytest.mark.parametrize("value", ["yes", "on", "2", " true", "no"])
@pytest.mark.parametrize("variable", ["S3_1_USE_SSL", "S3_1_USE_IAM", "S3_1_SKIP_SSL_VERIFICATION", "ALLOW_DELETE"])
def test_other_boolean_spellings_refused(variable, value):
    report = parse_s3manager_env({**BASE, variable: value})
    assert report.roles == ()
    assert report.errors == (
        f"{variable} must be one of 1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False (got {value!r})",
    )


def test_empty_boolean_means_default():
    report = parse_s3manager_env({**BASE, "S3_1_USE_SSL": "", "ALLOW_DELETE": "", "S3_1_ENDPOINT": "minio:9000"})
    assert report.errors == ()
    assert report.roles[0]["endpoint_url"] == "https://minio:9000"
    assert "allow_delete" not in report.roles[0]
