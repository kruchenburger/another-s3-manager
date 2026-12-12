"""ENDPOINT, USE_SSL and REGION (rows 2, 3, 8)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env

BASE = {"S3_1_NAME": "x", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value"}


def role(**env):
    report = parse_s3manager_env({**BASE, **env})
    assert report.errors == ()
    return report.roles[0]


def errors(**env):
    return parse_s3manager_env({**BASE, **env}).errors


@pytest.mark.parametrize("env", [{}, {"S3_1_ENDPOINT": "s3.amazonaws.com"}])
def test_default_endpoint_is_aws_credentials_role(env):
    result = role(**env)
    assert result["type"] == "credentials"
    assert "endpoint_url" not in result
    assert result["use_ssl"] is True
    assert "addressing_style" not in result


@pytest.mark.parametrize(("use_ssl", "url"), [("true", "https://minio:9000"), ("false", "http://minio:9000")])
def test_custom_endpoint_is_s3_compatible_with_scheme_from_use_ssl(use_ssl, url):
    result = role(S3_1_ENDPOINT="minio:9000", S3_1_USE_SSL=use_ssl)
    assert result["type"] == "s3_compatible"
    assert result["endpoint_url"] == url
    assert result["use_ssl"] is (use_ssl == "true")


def test_custom_endpoint_defaults_to_https():
    assert role(S3_1_ENDPOINT="files.example.com")["endpoint_url"] == "https://files.example.com"


@pytest.mark.parametrize(
    ("value", "url", "use_ssl"),
    [("http://minio:9000", "http://minio:9000", False), ("HTTPS://r2.example.com/", "https://r2.example.com", True)],
)
def test_endpoint_with_scheme_kept(value, url, use_ssl):
    result = role(S3_1_ENDPOINT=value)
    assert result["endpoint_url"] == url
    assert result["use_ssl"] is use_ssl


def test_scheme_contradicting_use_ssl_refused():
    assert errors(S3_1_ENDPOINT="http://minio:9000", S3_1_USE_SSL="true") == (
        "S3_1_ENDPOINT uses http:// but S3_1_USE_SSL says otherwise; make them agree or remove S3_1_USE_SSL",
    )


def test_scheme_agreeing_with_use_ssl_accepted():
    assert role(S3_1_ENDPOINT="http://minio:9000", S3_1_USE_SSL="false")["endpoint_url"] == "http://minio:9000"


@pytest.mark.parametrize(
    "value",
    [
        "minio:9000/bucket",
        "minio:9000?x=1",
        "user:pass@minio:9000",
        "ftp://minio:9000",
        "minio:notaport",
        "https://",
    ],
)
def test_endpoint_with_path_refused(value):
    message = (
        "S3_1_ENDPOINT must be host[:port], optionally with http:// or https://, without a path, query or user info"
    )
    assert errors(S3_1_ENDPOINT=value) == (message,)


def test_region_trimmed_and_omitted_when_empty():
    assert role(S3_1_REGION="  eu-central-1 ")["region"] == "eu-central-1"
    assert "region" not in role(S3_1_REGION="   ")
    assert "region" not in role()
