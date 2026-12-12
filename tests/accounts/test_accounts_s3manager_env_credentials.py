"""Access keys, USE_IAM and IAM_ENDPOINT (rows 4-7)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env


@pytest.mark.parametrize(
    ("present", "missing"),
    [("S3_1_SECRET_ACCESS_KEY", "S3_1_ACCESS_KEY_ID"), ("S3_1_ACCESS_KEY_ID", "S3_1_SECRET_ACCESS_KEY")],
)
def test_missing_key_refused_with_instance_name(present, missing):
    report = parse_s3manager_env({"S3_1_NAME": "prod", present: "value-1234"})
    assert report.errors == (f"please provide {missing} for instance prod",)
    assert report.roles == ()


def test_keys_land_on_the_role():
    report = parse_s3manager_env({"ACCESS_KEY_ID": "AKID", "SECRET_ACCESS_KEY": "the-secret"})
    assert report.roles[0]["access_key_id"] == "AKID"
    assert report.roles[0]["secret_access_key"] == "the-secret"


def test_use_iam_is_default_type_with_region_and_endpoint():
    report = parse_s3manager_env(
        {
            "S3_1_NAME": "iam",
            "S3_1_USE_IAM": "true",
            "S3_1_REGION": "eu-west-1",
            "S3_1_ENDPOINT": "s3.eu-west-1.amazonaws.com",
            "S3_1_SKIP_SSL_VERIFICATION": "false",
        }
    )
    assert report.errors == ()
    assert report.roles == (
        {
            "name": "iam",
            "type": "default",
            "description": "Set by environment variables (S3_1_*)",
            "region": "eu-west-1",
            "endpoint_url": "https://s3.eu-west-1.amazonaws.com",
            "use_ssl": True,
            "verify_ssl": True,
        },
    )


def test_use_iam_ignores_keys_with_warning():
    report = parse_s3manager_env({"USE_IAM": "true", "ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "SK-value"})
    role = report.roles[0]
    assert role["type"] == "default"
    assert "access_key_id" not in role and "secret_access_key" not in role
    assert report.warnings == (
        "ACCESS_KEY_ID is ignored for role Default because USE_IAM=true",
        "SECRET_ACCESS_KEY is ignored for role Default because USE_IAM=true",
    )


def test_iam_endpoint_warns():
    report = parse_s3manager_env({"USE_IAM": "true", "IAM_ENDPOINT": "http://169.254.170.2"})
    assert report.warnings == (
        "IAM_ENDPOINT is ignored; set AWS_EC2_METADATA_SERVICE_ENDPOINT to point the AWS SDK at another "
        "metadata endpoint",
    )
