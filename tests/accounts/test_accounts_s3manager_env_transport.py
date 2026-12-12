"""SKIP_SSL_VERIFICATION, SIGNATURE_TYPE and BUCKET_LOOKUP (rows 9-11)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env

BASE = {"S3_1_NAME": "x", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value"}


def test_skip_ssl_verification_maps_to_verify_false_and_warns():
    report = parse_s3manager_env({**BASE, "S3_1_SKIP_SSL_VERIFICATION": "true"})
    assert report.roles[0]["verify_ssl"] is False
    assert report.warnings == ("TLS verification is off for role x (S3_1_SKIP_SSL_VERIFICATION=true)",)
    assert parse_s3manager_env(BASE).roles[0]["verify_ssl"] is True


@pytest.mark.parametrize(
    ("value", "warnings", "errors"),
    [
        ("V4", (), ()),
        ("V4Streaming", (), ()),
        (
            "V2",
            (
                "S3_1_SIGNATURE_TYPE=V2: ASM signs with SigV4; servers that accept only SigV2 will refuse requests from role x",
            ),
            (),
        ),
        (
            "Anonymous",
            (),
            (
                "S3_1_SIGNATURE_TYPE=Anonymous is not supported: ASM signs every request; provide access keys or "
                "set S3_1_USE_IAM=true",
            ),
        ),
        ("Foo", (), ("S3_1_SIGNATURE_TYPE must be V4, V4Streaming or V2 (got 'Foo')",)),
    ],
)
def test_signature_types(value, warnings, errors):
    report = parse_s3manager_env({**BASE, "S3_1_SIGNATURE_TYPE": value})
    assert report.warnings == warnings
    assert report.errors == errors


def test_anonymous_without_keys_reports_only_the_signature():
    report = parse_s3manager_env({"S3_1_NAME": "x", "S3MANAGER_COMPAT": "auto", "S3_1_SIGNATURE_TYPE": "Anonymous"})
    assert len(report.errors) == 1 and "Anonymous" in report.errors[0]


@pytest.mark.parametrize(
    ("lookup", "endpoint", "style"),
    [
        ("Path", "", "path"),
        ("DNS", "minio:9000", "virtual"),
        ("Auto", "minio:9000", "path"),
        ("", "minio:9000", "path"),
        ("Auto", "s3.eu-west-1.amazonaws.com", None),
        ("Auto", "storage.googleapis.com", None),
        ("Auto", "", None),
    ],
)
def test_bucket_lookup(lookup, endpoint, style):
    report = parse_s3manager_env({**BASE, "S3_1_BUCKET_LOOKUP": lookup, "S3_1_ENDPOINT": endpoint})
    assert report.errors == ()
    assert report.roles[0].get("addressing_style") == style


def test_bucket_lookup_unknown_refused():
    report = parse_s3manager_env({**BASE, "S3_1_BUCKET_LOOKUP": "Foo"})
    assert report.errors == ("S3_1_BUCKET_LOOKUP must be Auto, Path or DNS (got 'Foo')",)
