"""Application-level options (rows 15-25)."""

import pytest

from another_s3_manager.accounts import parse_s3manager_env

TWO = {
    "S3_1_NAME": "one",
    "S3_1_ACCESS_KEY_ID": "AK",
    "S3_1_SECRET_ACCESS_KEY": "SK-value",
    "S3_2_NAME": "two",
    "S3_2_ACCESS_KEY_ID": "AK2",
    "S3_2_SECRET_ACCESS_KEY": "SK2-value",
}


def parse(**env):
    return parse_s3manager_env({**TWO, **env})


def test_allow_delete_false_on_every_role():
    assert [role["allow_delete"] for role in parse(ALLOW_DELETE="false").roles] == [False, False]


def test_allow_delete_true_omits_field():
    assert all("allow_delete" not in role for role in parse(ALLOW_DELETE="true").roles)
    assert all("allow_delete" not in role for role in parse().roles)


def test_bucket_name_becomes_allowed_buckets_on_every_role():
    roles = parse(BUCKET_NAME="photos, backups,,photos").roles
    assert [role["allowed_buckets"] for role in roles] == [["photos", "backups"], ["photos", "backups"]]
    assert roles[0]["allowed_buckets"] is not roles[1]["allowed_buckets"]


def test_bucket_name_invalid_refused():
    report = parse(BUCKET_NAME="ok-bucket,x")
    assert report.errors == ("BUCKET_NAME contains an invalid bucket name 'x'",)
    assert report.roles == ()


@pytest.mark.parametrize(
    ("env", "warning"),
    [
        (
            {"LIST_RECURSIVE": "true"},
            "LIST_RECURSIVE is ignored: ASM lists one folder level at a time; MCP list_files has recursive",
        ),
        ({"SHOW_VERSIONS": "true"}, "SHOW_VERSIONS is ignored: ASM shows only current object versions"),
        ({"SHOW_METADATA": "false"}, "SHOW_METADATA=false is ignored: ASM does not hide object metadata"),
        (
            {"TIMEOUT": "60"},
            "TIMEOUT is ignored: ASM has no server read/write timeout; S3 calls use a 10 s connect and 30 s read timeout",
        ),
        (
            {"S3_1_PUBLIC_URL": "https://cdn.example.com/{key}"},
            "S3_1_PUBLIC_URL is ignored: ASM has no public object-link templates",
        ),
        (
            {"S3_1_PRESIGN_URL": "https://files.example.com"},
            "S3_1_PRESIGN_URL is ignored: temporary links are signed for the endpoint ASM connects to",
        ),
        (
            {"S3_2_BUCKETS": "extra"},
            "S3_2_BUCKETS is ignored: ASM lists the buckets the credentials can see; use BUCKET_NAME or the "
            "role's bucket list to restrict access",
        ),
    ],
)
def test_ignored_options_warn_once_each(env, warning):
    report = parse(**env)
    assert report.errors == ()
    assert report.warnings == (warning,)


@pytest.mark.parametrize("env", [{"LIST_RECURSIVE": "false"}, {"SHOW_VERSIONS": "false"}, {"SHOW_METADATA": "true"}])
def test_options_at_their_s3manager_default_are_silent(env):
    assert parse(**env).warnings == ()


def test_tz_and_port_are_silent():
    report = parse(TZ="Europe/Berlin", PORT="8080")
    assert report.warnings == () and report.errors == ()


@pytest.mark.parametrize("value", ["SSE", "KMS", "SSE-C"])
def test_sse_types_refused(value):
    report = parse(SSE_TYPE=value, SSE_KEY="k" * 32)
    assert report.errors == (
        f"SSE_TYPE={value}: ASM does not apply server-side encryption to uploads; enable default encryption "
        "on the bucket and remove SSE_TYPE and SSE_KEY",
    )
    assert report.warnings == ()


def test_unknown_sse_type_warns():
    report = parse(SSE_TYPE="AES")
    assert report.errors == ()
    assert report.warnings == ("SSE_TYPE has an unknown value and is ignored (s3manager treats it as off)",)


def test_sse_key_alone_warns_without_value():
    report = parse(SSE_KEY="0123456789abcdef0123456789abcdef")
    assert report.warnings == ("SSE_KEY is ignored without SSE_TYPE; its value is not logged",)


def test_root_url_passed_through_raw_without_diagnostics():
    # The parser only carries ROOT_URL; config.resolve_base_path validates and maps it (ASM-86).
    report = parse(ROOT_URL=" teamx/ ")
    assert report.errors == () and report.warnings == ()
    assert report.root_url == " teamx/ "
    assert len(report.roles) == 2
    assert parse().root_url == ""


def test_public_url_template_with_oidc_issuer_refused():
    env = {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "SK-value", "PUBLIC_URL": "https://cdn/{key}"}
    report = parse_s3manager_env({**env, "OIDC_ISSUER": "https://idp.example.com"})
    assert report.errors == (
        "PUBLIC_URL is an s3manager object-link template; ASM uses PUBLIC_URL as its own address for single "
        "sign-on. Remove the template",
    )
    assert parse_s3manager_env(env).warnings == ("PUBLIC_URL is ignored: ASM has no public object-link templates",)


def test_unnumbered_public_url_without_template_is_asms_own():
    env = {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "SK-value", "PUBLIC_URL": "https://asm.example.com"}
    report = parse_s3manager_env({**env, "OIDC_ISSUER": "https://idp.example.com"})
    assert report.errors == () and report.warnings == ()
