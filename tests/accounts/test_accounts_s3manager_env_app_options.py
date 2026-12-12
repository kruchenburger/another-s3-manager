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


@pytest.mark.parametrize(
    ("env", "fields"),
    [
        ({"SSE_TYPE": "SSE"}, {"sse_type": "SSE-S3"}),
        ({"SSE_TYPE": "KMS"}, {"sse_type": "SSE-KMS"}),
        ({"SSE_TYPE": "KMS", "SSE_KEY": "alias/team-key"}, {"sse_type": "SSE-KMS", "sse_kms_key_id": "alias/team-key"}),
        ({"SSE_TYPE": "SSE-C", "SSE_KEY": "k" * 32}, {"sse_type": "SSE-C", "sse_customer_key_env": "SSE_KEY"}),
    ],
)
def test_sse_types_mapped_on_every_role(env, fields):
    report = parse(**env)
    assert report.errors == () and report.warnings == ()
    for role in report.roles:
        assert {key: value for key, value in role.items() if key.startswith("sse_")} == fields
    # The SSE-C key itself never enters a role: the role names its variable.
    assert all("k" * 32 not in role.values() for role in report.roles)


def test_sse_key_ignored_with_sse_warns():
    report = parse(SSE_TYPE="SSE", SSE_KEY="secret-kms-key-id")
    assert report.errors == ()
    assert report.warnings == ("SSE_KEY is ignored with SSE_TYPE=SSE; its value is not logged",)
    assert all("sse_kms_key_id" not in role for role in report.roles)


def test_sse_c_without_key_warns_and_keeps_the_roles():
    """Fail closed per role: the roles exist and refuse their requests until SSE_KEY is set."""
    report = parse(SSE_TYPE="SSE-C")
    assert report.errors == ()
    assert report.warnings == (
        "SSE_TYPE=SSE-C without SSE_KEY: these roles refuse their S3 requests until SSE_KEY "
        "(exactly 32 bytes) is set and ASM restarts",
    )
    assert all(role["sse_type"] == "SSE-C" and role["sse_customer_key_env"] == "SSE_KEY" for role in report.roles)


@pytest.mark.parametrize("value", ["sse", "kms", "SSE-S3", "aws:kms"])
def test_sse_type_is_case_sensitive_like_upstream(value):
    report = parse(SSE_TYPE=value)
    assert report.warnings == ("SSE_TYPE has an unknown value and is ignored (s3manager treats it as off)",)
    assert all("sse_type" not in role for role in report.roles)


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
