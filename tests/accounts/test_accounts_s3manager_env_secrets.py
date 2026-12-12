"""No diagnostic ever contains a secret; a refusal yields no roles (spec 2.1, 2.6)."""

import string

from hypothesis import given, settings
from hypothesis import strategies as st

from another_s3_manager.accounts import parse_s3manager_env
from another_s3_manager.accounts import s3manager_env as module

SECRET = st.text(alphabet=string.ascii_letters + string.digits + "/+=-_!@#%", min_size=16, max_size=40)

# Every refusal and warning path at once, plus each secret-bearing variable.
NOISY = {
    "S3_1_USE_SSL": "yes",
    "S3_1_SIGNATURE_TYPE": "Foo",
    "S3_1_BUCKET_LOOKUP": "Bar",
    "S3_1_ENDPOINT": "user:pw@minio:9000/path",
    "S3_1_SKIP_SSL_VERIFICATION": "true",
    "S3_1_IAM_ENDPOINT": "http://meta",
    "S3_1_PUBLIC_URL": "https://cdn/{key}",
    "S3_1_PRESIGN_URL": "https://p",
    "S3_1_BUCKETS": "b",
    "S3_2_NAME": "two",
    "S3_2_USE_IAM": "true",
    "S3_2_SIGNATURE_TYPE": "V2",
    "ALLOW_DELETE": "maybe",
    "LIST_RECURSIVE": "true",
    "SHOW_VERSIONS": "true",
    "SHOW_METADATA": "false",
    "BUCKET_NAME": "ok-bucket,x",
    "TIMEOUT": "5",
    "ROOT_URL": "teamx",
}


@settings(max_examples=60, deadline=None)
@given(secret=SECRET, sse_key=SECRET, other_secret=SECRET, sse_type=st.sampled_from(["", "SSE", "KMS", "SSE-C", "AES"]))
def test_no_diagnostic_contains_secret_values(secret, sse_key, other_secret, sse_type):
    env = {
        **NOISY,
        "S3_1_NAME": "one",
        "S3_1_ACCESS_KEY_ID": "AKID",
        "S3_1_SECRET_ACCESS_KEY": secret,
        "S3_2_ACCESS_KEY_ID": "AKID2",
        "S3_2_SECRET_ACCESS_KEY": other_secret,
        "SSE_KEY": sse_key,
        "SSE_TYPE": sse_type,
    }
    for candidate in (env, {**env, "S3_1_USE_SSL": "false", "ROOT_URL": "", "BUCKET_NAME": ""}):
        report = parse_s3manager_env(candidate)
        lines = report.warnings + report.errors
        assert lines
        for line in lines:
            for value in (secret, sse_key, other_secret, "pw@"):
                assert value not in line


def test_templates_only_interpolate_non_secret_fields():
    allowed = {"var", "name", "prefix", "value", "other"}
    for key, template in module._TEMPLATES.items():
        fields = {field for _, field, _, _ in string.Formatter().parse(template) if field}
        assert fields <= allowed, key


def test_errors_yield_no_roles():
    report = parse_s3manager_env(
        {"S3_1_NAME": "ok", "S3_1_ACCESS_KEY_ID": "AK", "S3_1_SECRET_ACCESS_KEY": "SK-value", "S3_1_USE_SSL": "yes"}
    )
    assert report.active is True
    assert report.errors and report.roles == () and report.sources == ()
