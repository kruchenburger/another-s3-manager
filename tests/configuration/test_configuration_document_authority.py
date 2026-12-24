"""What a save may omit, and what only the operator may change, over two documents (ASM-14)."""

from copy import deepcopy

import pytest

from another_s3_manager.configuration import document
from another_s3_manager.configuration.document import DocumentError

ENVELOPE = {"encrypted": {"format": 1, "token": "unreadable"}}
OTHER_ENVELOPE = {"encrypted": {"format": 1, "token": "also-unreadable"}}


def stored_role(**fields):
    return {"name": "a", "type": "credentials", "access_key_id": "id", "secret_access_key": ENVELOPE, **fields}


def keep(sent, *stored):
    roles = [deepcopy(sent)]
    document.preserve_role_secrets(roles, list(stored))
    return roles[0]


# --- Omitted secrets ---


@pytest.mark.parametrize("sent", [{}, {"secret_access_key": ""}, {"secret_access_key": "***REDACTED***"}])
def test_an_omitted_secret_keeps_the_stored_envelope_unopened(sent):
    old = stored_role()
    role = keep({"name": "a", "type": "credentials", **sent}, old)
    assert role["secret_access_key"] == ENVELOPE
    assert role["secret_access_key"] is not old["secret_access_key"], "a private copy"


@pytest.mark.parametrize(
    "sent", [{}, {"sse_kms_key_id": None}, {"sse_kms_key_id": " "}, {"sse_kms_key_id": "***REDACTED***"}]
)
@pytest.mark.parametrize("stored", [OTHER_ENVELOPE, "alias/plain", ["damaged"], [], 0, 7, False, {"a": 1}])
def test_an_omitted_kms_key_id_is_kept_and_never_becomes_the_bucket_default(sent, stored):
    """A redacted export leaves the field out: applying it back must not drop the key ID."""
    old = stored_role(sse_type="SSE-KMS", sse_kms_key_id=stored)
    sent = {"name": "a", "type": "credentials", "sse_type": "SSE-KMS", **sent}
    assert keep(sent, old)["sse_kms_key_id"] == stored


@pytest.mark.parametrize("stored", [["damaged"], [], {}, 0, 7, False])
def test_an_omitted_damaged_secret_is_kept_as_it_is(stored):
    kept = keep({"name": "a", "type": "credentials"}, stored_role(secret_access_key=stored))["secret_access_key"]
    assert kept == stored and type(kept) is type(stored)


def test_a_kms_key_id_goes_only_when_asked_or_when_the_mode_changes():
    old = stored_role(sse_type="SSE-KMS", sse_kms_key_id=OTHER_ENVELOPE)
    base = {"name": "a", "type": "credentials", "sse_type": "SSE-KMS"}
    cleared = keep({**base, "sse_kms_key_id_clear": True}, old)
    assert "sse_kms_key_id" not in cleared and "sse_kms_key_id_clear" not in cleared
    assert "sse_kms_key_id" not in keep({**base, "sse_type": "SSE-S3"}, old)
    assert keep({**base, "sse_kms_key_id": "alias/new"}, old)["sse_kms_key_id"] == "alias/new"


def test_a_renamed_role_is_new_and_inherits_no_secret():
    with pytest.raises(ValueError, match="secret_access_key is required for new credentials role"):
        keep({"name": "b", "type": "credentials"}, stored_role())


def test_the_web_merge_carries_envelopes_through_both_passes():
    old = [stored_role(sse_type="SSE-KMS", sse_kms_key_id=OTHER_ENVELOPE)]
    roles = [{"name": "a", "type": "credentials", "access_key_id": "id", "sse_kms_key_id": ""}]
    document.merge_role_security_fields(roles, old)
    document.merge_role_security_fields(roles, old)
    document.preserve_role_secrets(roles, old)
    assert (roles[0]["secret_access_key"], roles[0]["sse_kms_key_id"]) == (ENVELOPE, OTHER_ENVELOPE)
    assert roles[0]["sse_type"] == "SSE-KMS"


# --- Operator-only settings ---

OPERATOR = {
    "roles": [],
    "auth": {"local_login": "all", "oidc": {"email_linking": False}},
    "mcp_oauth": {"enabled": True, "clients": [{"id": "adm_x"}], "grant_days": 7},
}


def edited(**changes):
    return {**deepcopy(OPERATOR), **changes}


@pytest.mark.parametrize(
    ("new", "paths"),
    [
        (edited(), ()),
        (
            edited(auth={"local_login": "off", "oidc": {"email_linking": False, "display_name": "x"}}),
            ("auth.local_login", "auth.oidc.display_name"),
        ),
        (edited(auth={"local_login": "all", "oidc": {"email_linking": True}}), ("auth.oidc.email_linking",)),
        (edited(auth={"local_login": "all", "oidc": {"email_linking": 0}}), ("auth.oidc.email_linking",)),
        (edited(auth={}), ("auth.local_login", "auth.oidc.email_linking")),
        (edited(mcp_oauth={**OPERATOR["mcp_oauth"], "grant_days": 30}), ("mcp_oauth.grant_days",)),
        (edited(mcp_oauth={**OPERATOR["mcp_oauth"], "enabled": 1}), ("mcp_oauth.enabled",)),
        (edited(mcp_oauth={"enabled": True, "grant_days": 7}), ("mcp_oauth.clients",)),
        (edited(mcp_oauth=None), ("mcp_oauth",)),
        (
            edited(auth={}, mcp_oauth={}),
            (
                "auth.local_login",
                "auth.oidc.email_linking",
                "mcp_oauth.clients",
                "mcp_oauth.enabled",
            ),
        ),
    ],
)
def test_changed_operator_settings_names_each_path(new, paths):
    found = document.changed_operator_settings(new, OPERATOR)
    if new["mcp_oauth"] == {}:
        paths += ("mcp_oauth.grant_days",)
    assert found == paths


def test_the_empty_object_shown_for_an_absent_mcp_oauth_is_no_change():
    assert document.changed_operator_settings({"mcp_oauth": {}}, {}) == ()


def test_a_web_save_cannot_change_an_operator_setting_but_may_change_others():
    candidate = edited(max_file_size=4096)
    document.enforce_web_authority(candidate, OPERATOR, set())
    assert candidate["max_file_size"] == 4096
    local_login = {"local_login": "admins", "oidc": {"email_linking": False}}
    for refused_edit in (edited(mcp_oauth={}), edited(auth=local_login)):
        with pytest.raises(DocumentError) as caught:
            document.enforce_web_authority(refused_edit, OPERATOR, set())
        assert caught.value.code == "CONFIG_OPERATOR_ONLY"


# --- Approved SSE-C roles ---

APPROVED = {
    "name": "vault",
    "type": "s3_compatible",
    "endpoint_url": "https://s3.example.com",
    "access_key_id": "id",
    "secret_access_key": ENVELOPE,
    "region": None,
    "verify_ssl": "true",
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_VAULT",
    "description": "old",
    "allowed_buckets": ["one"],
    "allow_delete": False,
}


def web_save(role, approved=("vault",)):
    candidate = {"roles": [deepcopy(role)]}
    document.enforce_web_authority(candidate, {"roles": [deepcopy(APPROVED)]}, set(approved))
    return candidate["roles"][0]


def shown(**changes):
    """The role as a browser sends it back: no secret, an empty field left out."""
    return {
        key: value
        for key, value in {**APPROVED, **changes}.items()
        if key not in ("secret_access_key",) and value is not None
    }


def test_editable_fields_change_and_every_other_stored_field_stays_exactly():
    saved = web_save(shown(description="new", allowed_buckets=[], allow_delete=True, region=""))
    assert saved == {**APPROVED, "description": "new", "allowed_buckets": [], "allow_delete": True}
    assert "region" in saved and saved["region"] is None, "null did not become absent or blank"


def test_omitted_editable_fields_follow_the_web_rules():
    sent = {key: value for key, value in shown().items() if key not in document.SSE_ROLE_EDITABLE_FIELDS}
    saved = web_save(sent)
    assert "description" not in saved and "allowed_buckets" not in saved
    assert saved["allow_delete"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"endpoint_url": "https://evil.example.com"},
        {"endpoint_url": "https://s3.example.com/"},
        {"access_key_id": "other"},
        {"secret_access_key": "new-secret"},
        {"region": "eu-1"},
        {"verify_ssl": True},
        {"type": "credentials"},
        {"sse_type": None},
        {"sse_type": "SSE-S3"},
        {"sse_customer_key_env": "ASM_SSE_KEY_OTHER"},
        {"unknown_field": 1},
    ],
)
def test_any_other_field_of_an_approved_role_is_operator_only(change):
    # shown() leaves None out; an explicit null must still count as sent.
    role = {**shown(), **change}
    with pytest.raises(DocumentError) as caught:
        web_save(role)
    assert caught.value.code == "CONFIG_OPERATOR_ONLY"
    assert next(iter(change)) in caught.value.reason
    assert "new-secret" not in str(caught.value)
    # The same edit of an unapproved role is an ordinary edit.
    assert web_save(role, approved=()) == role


def test_deleting_an_approved_role_and_adding_one_under_a_new_name_are_allowed():
    candidate = {"roles": [{"name": "vault-2", "type": "default", "sse_type": "SSE-C"}]}
    document.enforce_web_authority(candidate, {"roles": [APPROVED]}, {"vault"})
    assert [role["name"] for role in candidate["roles"]] == ["vault-2"]
