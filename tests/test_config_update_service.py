"""Characterize the update contract independently of file reload and runtime defaults."""

import logging

import pytest
from fastapi import HTTPException

from another_s3_manager import access, config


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
            500,
            {"code": "INTERNAL", "message": "Failed to update config — see server logs"},
        ),
    ],
)
async def test_first_error_stops_publication(monkeypatch, payload, status, detail):
    from another_s3_manager import main

    def load(*, force_reload):
        assert force_reload and "roles" in payload
        return {"roles": [{"name": "a", "type": "default", "sse_type": "SSE-KMS", "sse_kms_key_id": "alias/old"}]}

    def unexpected(*args):
        pytest.fail("A failed validation must not publish, prune or invalidate caches")

    monkeypatch.setattr(config, "is_config_writable", lambda: True)
    monkeypatch.setattr(main, "load_config", load)
    monkeypatch.setattr(main, "save_config", unexpected)
    monkeypatch.setattr(main.users_module, "prune_role_grants", unexpected)
    monkeypatch.setattr(main, "clear_s3_clients_cache", unexpected)
    with pytest.raises(HTTPException) as exc:
        await main.update_config(None, payload, {"is_admin": True}, True)
    assert (exc.value.status_code, exc.value.detail) == (status, detail)


async def test_pre_prune_permission_error_is_internal_and_stops_before_save(monkeypatch):
    from another_s3_manager import main

    events = []

    def prune(names):
        events.append(names)
        raise PermissionError("fixture")

    monkeypatch.setattr(config, "is_config_writable", lambda: True)
    monkeypatch.setattr(main, "load_config", lambda force_reload: {"roles": []})
    monkeypatch.setattr(main.users_module, "prune_role_grants", prune)
    monkeypatch.setattr(main, "save_config", events.append)
    monkeypatch.setattr(main, "clear_s3_clients_cache", lambda: events.append("clear"))
    with pytest.raises(HTTPException) as exc:
        await main.update_config(None, {"roles": [{"name": "new", "type": "default"}]}, {"is_admin": True}, True)
    assert events == [{"new"}]
    assert exc.value.status_code == 500
    assert exc.value.detail == {"code": "INTERNAL", "message": "Failed to update config - see server logs"}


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
    candidate = config.prepare_config_update(new, old)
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
    candidate = config.prepare_config_update({"roles": []}, old)
    assert candidate["max_file_size"] is None
    assert candidate["max_client_load"] == "0"
    assert candidate["move_max_objects"] == 42
    assert candidate["mcp_list_page_size"] == 0
    with pytest.raises(ValueError):
        config.prepare_config_update({"roles": []}, {})


def test_secrets_then_managed_role_then_encryption(monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_STORE", "k" * 32)
    role = {
        "name": "store",
        "type": "s3_compatible",
        "access_key_id": "id",
        "endpoint_url": "http://store.example",
        "sse_type": "SSE-C",
        "sse_customer_key_env": "ASM_SSE_KEY_STORE",
    }
    with pytest.raises(config.ConfigUpdateError) as error:
        config.prepare_config_update({"roles": [role]}, {})
    assert error.value.status_code == 400
    assert error.value.detail == "secret_access_key is required for new s3_compatible role"
    role["secret_access_key"] = "fixture"
    with pytest.raises(config.ConfigUpdateError) as error:
        config.prepare_config_update({"roles": [role]}, {})
    assert error.value.status_code == 422
    assert error.value.detail == (
        "role 'store': ASM_SSE_KEY_STORE is set in the environment, so an SSE-C role that reads it "
        "can only be added in config.json; edit config.json and restart"
    )


def test_publication_order_and_mapping_diagnostics():
    events = []
    rule = {"claim": "groups", "value": "editors", "roles": ["old"]}

    def record(event):
        assert access.role_grants_lock._is_owned()
        events.append(event)

    def load(*, force_reload):
        assert force_reload
        record("load")
        return {"roles": [{"name": "old"}], "auth": {"oidc": {"role_mapping": {"rules": [rule]}}}}

    def save(candidate):
        assert candidate["auth"]["oidc"]["role_mapping"]["rules"] == []
        assert candidate["roles"] == [{"name": "new", "type": "default"}]
        assert "added_roles" not in candidate and "removed_roles" not in candidate
        record("save")

    removed = config.apply_config_update(
        {"roles": [{"name": "new", "type": "default"}]},
        load=load,
        save=save,
        prune=record,
        clear_clients=lambda: record("clear"),
        log=logging.getLogger(__name__),
    )
    assert events == ["load", {"new"}, "save", {"old"}, "clear"]
    assert removed == (0,)
    assert rule["roles"] == ["old"]


def test_role_storage_limits_apply_only_to_new_names():
    def payload(name):
        return {"roles": [{"name": name, "type": "default"}]}

    valid = payload("界" * 255)
    assert config.prepare_config_update(valid, {})["roles"] == valid["roles"]
    for name, message in (
        ("界" * 256, f"Role name must be at most 255 characters: '{'界' * 40}…'"),
        ("bad\0role", "Role name must not contain a NUL character."),
    ):
        with pytest.raises(config.ConfigUpdateError) as caught:
            config.prepare_config_update(payload(name), {})
        assert (caught.value.status_code, caught.value.detail) == (400, message)
        kept = config.prepare_config_update(payload(name), payload(name))
        assert kept["roles"][0]["name"] == name


def test_pruning_keeps_admit_rules_and_drops_truly_empty_ones():
    rules = [
        {"claim": "groups", "value": "admit-only", "admit": True},
        {"claim": "groups", "value": "admit-last-role", "roles": ["old"], "admit": True},
        {"claim": "groups", "value": "lost-last-role", "roles": ["old"]},
        {"claim": "groups", "value": "keeps-other", "roles": ["old", "kept"]},
    ]
    old = {"roles": [{"name": "old"}, {"name": "kept"}], "auth": {"oidc": {"role_mapping": {"rules": rules}}}}
    result = config.merge_and_validate_update({"roles": [{"name": "kept"}]}, old)
    kept = result["auth"]["oidc"]["role_mapping"]["rules"]
    assert [rule["value"] for rule in kept] == ["admit-only", "admit-last-role", "keeps-other"]
    assert kept[1]["roles"] == [] and kept[1]["admit"] is True
    assert result.removed_mapping_rules == (2,)


@pytest.mark.parametrize("stored", [True, False, None])
def test_email_linking_is_file_managed(stored):
    old = {"roles": [], "auth": {"oidc": {} if stored is None else {"email_linking": stored}}}
    # An omission keeps the stored value, whatever else the save changes.
    kept = config.merge_and_validate_update({"roles": [], "auth": {"oidc": {"display_name": "SSO"}}}, old)
    assert kept["auth"]["oidc"].get("email_linking") == stored
    assert config.merge_and_validate_update({"roles": []}, old)["auth"]["oidc"].get("email_linking") == stored
    for changed in ({True, False} - {stored}) | ({True} if stored is None else set()):
        with pytest.raises(ValueError, match="Set auth.oidc.email_linking in config.json"):
            config.merge_and_validate_update({"roles": [], "auth": {"oidc": {"email_linking": changed}}}, old)
    if stored is not None:
        same = {"roles": [], "auth": {"oidc": {"email_linking": stored}}}
        assert config.merge_and_validate_update(same, old)["auth"]["oidc"]["email_linking"] is stored


@pytest.mark.parametrize("stored", [None, {}, {"personal_tokens": "admins"}])
def test_mcp_oauth_is_file_managed(stored):
    old = {"roles": []} if stored is None else {"roles": [], "mcp_oauth": stored}
    # A save without the key keeps it; GET /api/config answers {} for an absent object.
    for unchanged in ({"roles": []}, {"roles": [], "mcp_oauth": {} if stored is None else dict(stored)}):
        kept = config.merge_and_validate_update(unchanged, old)
        assert kept.get("mcp_oauth", _MISSING) == (_MISSING if stored is None else stored)
    for changed in ({"personal_tokens": "off"}, {"personal_tokens": "all", "enabled": True}):
        with pytest.raises(ValueError, match="Set mcp_oauth in config.json"):
            config.merge_and_validate_update({"roles": [], "mcp_oauth": changed}, old)


_MISSING = object()


def test_personal_tokens_survive_the_settings_route():
    """The SPA sends back what GET returned; the stored policy stays and a change is a 422."""
    stored = {"roles": [], "mcp_oauth": {"personal_tokens": "admins"}}
    kept = config.prepare_config_update({"roles": [], "mcp_oauth": {"personal_tokens": "admins"}}, stored)
    assert kept["mcp_oauth"] == {"personal_tokens": "admins"}
    assert config.prepare_config_update({"roles": []}, stored)["mcp_oauth"] == {"personal_tokens": "admins"}
    with pytest.raises(config.ConfigUpdateError) as caught:
        config.prepare_config_update({"roles": [], "mcp_oauth": {"personal_tokens": "all"}}, stored)
    assert (caught.value.status_code, caught.value.detail) == (422, "Set mcp_oauth in config.json")
