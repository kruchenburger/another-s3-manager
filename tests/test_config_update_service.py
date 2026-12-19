"""Characterize the update contract independently of file reload and runtime defaults."""

import pytest

from another_s3_manager import config
from another_s3_manager.configuration import document
from tests.settings_store import merge_update, prepare_update


def test_second_security_merge_is_not_a_noop_when_clearing_and_switching_mode():
    old = [{"name": "a", "sse_type": "SSE-KMS", "sse_kms_key_id": "alias/old"}]
    roles = [{"name": "a", "sse_type": "SSE-S3", "sse_kms_key_id": "", "sse_kms_key_id_clear": True}]
    config.merge_role_security_fields(roles, old)
    assert "sse_kms_key_id" not in roles[0]
    with pytest.raises(KeyError, match="sse_kms_key_id"):
        config.merge_role_security_fields(roles, old)


@pytest.mark.parametrize(
    "payload,status,detail",
    [
        ({"auth": None}, 400, "Invalid config structure: 'roles' is required"),
        ({"roles": [{"name": " bad"}], "auth": None}, 400, "Invalid role name: ' bad'"),
        ({"roles": [], "auth": None, "enable_lazy_loading": 1}, 422, "auth must be an object"),
        ({"roles": [], "enable_lazy_loading": 0, "max_file_size": 0}, 400, "enable_lazy_loading must be a boolean"),
        ({"roles": [], "max_file_size": None, "move_max_objects": 0}, 400, "max_file_size must be a valid integer"),
        (
            {"roles": [], "move_max_objects": False, "max_client_load": 0},
            400,
            "move_max_objects must be a positive integer",
        ),
        (
            {"roles": [], "max_client_load": 0, "presigned_url_default_ttl": 1},
            400,
            "max_client_load must be between 1 and 200000",
        ),
        (
            {"roles": [], "presigned_url_max_ttl": 2, "preview_text_extensions": 1},
            400,
            "presigned_url_max_ttl must be between 60 and 604800 seconds",
        ),
        (
            {"roles": [], "preview_text_extensions": [1], "password_min_digits": -1},
            400,
            "preview_text_extensions must contain only strings",
        ),
        ({"roles": [], "password_min_digits": None, "mcp_enabled": 0}, 400, "password_min_digits must be an integer"),
        ({"roles": [{"name": "a"}], "mcp_enabled": 0, "mcp_list_page_size": 0}, 422, "mcp_enabled must be boolean"),
        ({"roles": [{"name": "a"}], "mcp_list_page_size": 0}, 422, "mcp_list_page_size must be 1..10000"),
        (
            {"roles": [{"name": "a", "type": "credentials", "access_key_id": "AKIA" + "A" * 16}, {"name": "b"}]},
            400,
            "Role must have 'name' and 'type'",
        ),
        (
            {
                "roles": [
                    {
                        "name": "a",
                        "type": "default",
                        "sse_type": "SSE-S3",
                        "sse_kms_key_id": "",
                        "sse_kms_key_id_clear": True,
                    }
                ]
            },
            None,
            "sse_kms_key_id",
        ),
    ],
)
def test_the_first_error_is_the_answer(payload, status, detail):
    old = {"roles": [{"name": "a", "type": "default", "sse_type": "SSE-KMS", "sse_kms_key_id": "alias/old"}]}
    # A contradictory clear-and-switch is not a rule violation: it has no status of its own.
    with pytest.raises(config.ConfigUpdateError if status else KeyError) as error:
        prepare_update(payload, old)
    if status:
        assert (error.value.status_code, error.value.detail) == (status, detail)
    else:
        assert error.value.args == (detail,)


def test_prepare_resolves_only_missing_limits_and_normalizes_the_private_copy(monkeypatch):
    monkeypatch.setenv("ENABLE_LAZY_LOADING", "false")
    monkeypatch.setenv("MOVE_MAX_OBJECTS", "7")
    monkeypatch.setenv("MAX_FILE_SIZE", "invalid")
    monkeypatch.setenv("MAX_CLIENT_LOAD", "invalid")
    old = {"move_max_objects": 8, "upload_inline_extensions": [".PDF"], "mcp_enabled": False}
    new = {
        "roles": [],
        "max_file_size": "1024",
        "max_client_load": "50",
        "move_max_objects": None,
        "preview_text_extensions": ["..TXT", "", "  ", " A ", "."],
    }
    candidate = prepare_update(new, old)
    assert candidate["enable_lazy_loading"] is False
    assert candidate["max_file_size"] == "1024"
    assert candidate["max_client_load"] == 50
    assert candidate["move_max_objects"] == 7
    assert candidate["preview_text_extensions"] == ["txt", " a ", ""]
    assert candidate["upload_inline_extensions"] == [".PDF"]
    assert candidate["mcp_enabled"] is False
    assert candidate["mcp_list_page_size"] is None
    assert new["max_client_load"] == "50" and "upload_inline_extensions" not in new


def test_preserved_values_skip_request_checks_and_environment(monkeypatch):
    monkeypatch.setenv("MAX_FILE_SIZE", "invalid")
    old = {"max_file_size": None, "max_client_load": "0", "move_max_objects": "42", "mcp_list_page_size": 0}
    candidate = prepare_update({"roles": []}, old)
    assert candidate["max_file_size"] is None
    assert candidate["max_client_load"] == "0"
    assert candidate["move_max_objects"] == 42
    assert candidate["mcp_list_page_size"] == 0
    with pytest.raises(ValueError):
        prepare_update({"roles": []}, {})


def test_secrets_then_encryption():
    role = {
        "name": "store",
        "type": "s3_compatible",
        "access_key_id": "id",
        "endpoint_url": "http://store.example",
        "sse_type": "SSE-C",
        "sse_customer_key_env": "ASM_SSE_KEY_STORE",
    }
    with pytest.raises(config.ConfigUpdateError) as error:
        prepare_update({"roles": [role]}, {})
    assert error.value.status_code == 400
    assert error.value.detail == "secret_access_key is required for new s3_compatible role"
    role["secret_access_key"] = "fixture"
    with pytest.raises(config.ConfigUpdateError) as error:
        prepare_update({"roles": [role]}, {})
    assert error.value.status_code == 422
    assert error.value.detail == (
        "role 'store': endpoint: SSE-C sends the key with every request; use an HTTPS endpoint"
    )


def test_role_storage_limits_apply_only_to_new_names():
    def payload(name):
        return {"roles": [{"name": name, "type": "default"}]}

    valid = payload("界" * 255)
    assert prepare_update(valid, {})["roles"] == valid["roles"]
    for name, message in (
        ("界" * 256, f"Role name must be at most 255 characters: '{'界' * 40}…'"),
        ("bad\0role", "Role name must not contain a NUL character."),
    ):
        with pytest.raises(config.ConfigUpdateError) as caught:
            prepare_update(payload(name), {})
        assert (caught.value.status_code, caught.value.detail) == (400, message)
        kept = prepare_update(payload(name), payload(name))
        assert kept["roles"][0]["name"] == name


def test_pruning_keeps_admit_rules_and_drops_truly_empty_ones():
    rules = [
        {"claim": "groups", "value": "admit-only", "admit": True},
        {"claim": "groups", "value": "admit-last-role", "roles": ["old"], "admit": True},
        {"claim": "groups", "value": "lost-last-role", "roles": ["old"]},
        {"claim": "groups", "value": "keeps-other", "roles": ["old", "kept"]},
    ]
    old = {"roles": [{"name": "old"}, {"name": "kept"}], "auth": {"oidc": {"role_mapping": {"rules": rules}}}}
    result = merge_update({"roles": [{"name": "kept"}]}, old)
    kept = result["auth"]["oidc"]["role_mapping"]["rules"]
    assert [rule["value"] for rule in kept] == ["admit-only", "admit-last-role", "keeps-other"]
    assert kept[1]["roles"] == [] and kept[1]["admit"] is True
    assert result.removed_mapping_rules == (2,)


def web_save(new, old):
    """What a web administrator's save would publish."""
    return document.prepare_web_publication(new, old, config, unavailable=(), locked=(), compatible=True)


@pytest.mark.parametrize("stored", [True, False, None])
def test_email_linking_belongs_to_the_operator(stored):
    old = {"roles": [], "auth": {"oidc": {} if stored is None else {"email_linking": stored}}}
    # An omission keeps the stored value, whatever else the save changes.
    kept = merge_update({"roles": [], "auth": {"oidc": {"display_name": "SSO"}}}, old)
    assert kept["auth"]["oidc"].get("email_linking") == stored
    assert merge_update({"roles": []}, old)["auth"]["oidc"].get("email_linking") == stored
    for changed in ({True, False} - {stored}) | ({True} if stored is None else set()):
        with pytest.raises(document.DocumentError, match="auth.oidc.email_linking") as caught:
            web_save({"roles": [], "auth": {"oidc": {"email_linking": changed}}}, old)
        assert caught.value.code == "CONFIG_OPERATOR_ONLY"
    if stored is not None:
        same = {"roles": [], "auth": {"oidc": {"email_linking": stored}}}
        assert merge_update(same, old)["auth"]["oidc"]["email_linking"] is stored


@pytest.mark.parametrize("stored", [None, {}, {"personal_tokens": "admins"}])
def test_mcp_oauth_belongs_to_the_operator(stored):
    old = {"roles": []} if stored is None else {"roles": [], "mcp_oauth": stored}
    # A save without the key keeps it; GET /api/config answers {} for an absent object.
    for unchanged in ({"roles": []}, {"roles": [], "mcp_oauth": {} if stored is None else dict(stored)}):
        kept = merge_update(unchanged, old)
        assert kept.get("mcp_oauth", _MISSING) == (_MISSING if stored is None else stored)
    for changed in ({"personal_tokens": "off"}, {"personal_tokens": "all", "enabled": True}):
        with pytest.raises(document.DocumentError, match="mcp_oauth") as caught:
            web_save({"roles": [], "mcp_oauth": changed}, old)
        assert caught.value.code == "CONFIG_OPERATOR_ONLY"


_MISSING = object()


def test_personal_tokens_survive_the_settings_route():
    """The SPA sends back what GET returned; the stored policy stays and a change is refused."""
    stored = {"roles": [], "mcp_oauth": {"personal_tokens": "admins"}}
    kept = prepare_update({"roles": [], "mcp_oauth": {"personal_tokens": "admins"}}, stored)
    assert kept["mcp_oauth"] == {"personal_tokens": "admins"}
    assert prepare_update({"roles": []}, stored)["mcp_oauth"] == {"personal_tokens": "admins"}
    with pytest.raises(document.DocumentError) as caught:
        web_save({"roles": [], "mcp_oauth": {"personal_tokens": "all"}}, stored)
    assert caught.value.code == "CONFIG_OPERATOR_ONLY"
