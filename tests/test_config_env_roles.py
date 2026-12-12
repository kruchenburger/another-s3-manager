"""Config publication of s3manager environment roles (spec 2.2, 2.3)."""

import json
import logging

import pytest

ENV = {
    "S3_1_NAME": "local",
    "S3_1_ENDPOINT": "minio:9000",
    "S3_1_ACCESS_KEY_ID": "smokeadmin",
    "S3_1_SECRET_ACCESS_KEY": "Sm0ke-Secret-9f2c",
    "S3_1_USE_SSL": "false",
}
SECRET = ENV["S3_1_SECRET_ACCESS_KEY"]
PLACEHOLDER = {"name": "Default", "type": "default", "description": "Use default AWS credentials"}
FILE_ROLE = {"name": "Files", "type": "default"}


@pytest.fixture
def config():
    import another_s3_manager.config as config_module

    return config_module


@pytest.fixture
def env(monkeypatch):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)


def write(config, data):
    config.CONFIG_FILE.write_text(json.dumps(data), encoding="utf-8")


def names(cfg):
    return [role["name"] for role in cfg["roles"]]


def test_load_config_prepends_env_roles(config, env):
    write(config, {"roles": [FILE_ROLE]})
    loaded = config.load_config(force_reload=True)
    assert names(loaded) == ["local", "Files"]
    assert loaded["roles"][0] == {
        "name": "local",
        "type": "s3_compatible",
        "description": "Set by environment variables (S3_1_*)",
        "access_key_id": "smokeadmin",
        "secret_access_key": SECRET,
        "endpoint_url": "http://minio:9000",
        "use_ssl": False,
        "verify_ssl": True,
        "addressing_style": "path",
    }


def test_cache_and_file_stay_file_only(config, env):
    write(config, {"roles": [FILE_ROLE]})
    loaded = config.load_config(force_reload=True)
    loaded["roles"].append({"name": "mutated"})
    assert names(config._config_cache) == ["Files"]
    assert names(config.load_config()) == ["local", "Files"]
    assert "local" not in config.CONFIG_FILE.read_text(encoding="utf-8")


def test_default_config_has_no_placeholder_when_env_roles(config, env, monkeypatch):
    assert config._get_default_config()["roles"] == []
    for key in ENV:
        monkeypatch.delenv(key)
    assert config._get_default_config()["roles"] == [PLACEHOLDER]


def test_missing_file_shows_only_env_roles(config, env):
    config.CONFIG_FILE.unlink()
    assert names(config.load_config()) == ["local"]


def test_placeholder_default_yields_to_env_default(config, monkeypatch):
    monkeypatch.setenv("ACCESS_KEY_ID", "AK")
    monkeypatch.setenv("SECRET_ACCESS_KEY", "SK-value-1234")
    write(config, {"roles": [PLACEHOLDER, FILE_ROLE]})
    loaded = config.load_config(force_reload=True)
    assert names(loaded) == ["Default", "Files"]
    assert loaded["roles"][0]["type"] == "credentials"


def test_conflicting_file_role_is_config_invalid(config, env):
    write(config, {"roles": [FILE_ROLE]})
    previous = config.load_config(force_reload=True)
    write(config, {"roles": [{"name": "local", "type": "default"}]})
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert str(caught.value) == (
        "role 'local' is defined in config.json and by environment variables (S3_1_*); rename or remove one"
    )
    # Never applied: the cache still holds the previous file, and every read keeps refusing.
    assert names(config._config_cache) == ["Files"] and names(previous) == ["local", "Files"]
    with pytest.raises(config.ConfigInvalid):
        config.load_config()


def test_save_strips_env_roles_and_warns_names_only(config, env, caplog):
    write(config, {"roles": [FILE_ROLE]})
    loaded = config.load_config(force_reload=True)
    with caplog.at_level(logging.WARNING, logger="another_s3_manager.config"):
        config.save_config(loaded)
    saved = config.CONFIG_FILE.read_text(encoding="utf-8")
    assert names(json.loads(saved)) == ["Files"]
    assert SECRET not in saved and "smokeadmin" not in saved
    assert "dropped environment role(s) local from a config save" in caplog.text
    assert SECRET not in caplog.text


def test_merge_update_drops_unchanged_env_role(config, env):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    payload_role = {k: v for k, v in old["roles"][0].items() if k != "secret_access_key"}
    payload_role["managed_by_env"] = True
    result = config.merge_and_validate_update({"roles": [payload_role, FILE_ROLE]}, old)
    assert names(result) == ["Files"]


@pytest.mark.parametrize("secret", [None, "", "***REDACTED***"])
def test_merge_update_accepts_env_role_as_get_shows_it(config, env, secret):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    payload_role = {k: v for k, v in old["roles"][0].items() if k != "secret_access_key"}
    if secret is not None:
        payload_role["secret_access_key"] = secret
    result = config.merge_and_validate_update({"roles": [payload_role, FILE_ROLE]}, old)
    assert names(result) == ["Files"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("allowed_buckets", ["other"]),
        ("allow_delete", False),
        ("endpoint_url", "http://elsewhere:9000"),
        ("type", "default"),
        ("secret_access_key", "a-different-secret"),
        # The real secret too: accepting it would confirm a guess.
        ("secret_access_key", SECRET),
        ("description", "Renamed in the UI"),
        ("managed_by_env", False),
        ("extra_field", "x"),
    ],
)
def test_merge_update_rejects_edited_env_role(config, env, field, value):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    edited = {**old["roles"][0], field: value}
    with pytest.raises(ValueError) as caught:
        config.merge_and_validate_update({"roles": [edited, FILE_ROLE]}, old)
    assert str(caught.value) == (
        "Role 'local' is set by environment variables and can't be changed here. Change S3_1_* and restart."
    )


def test_merge_update_omitted_roles_keep_file_roles_only(config, env):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    assert names(config.merge_and_validate_update({}, old)) == ["Files"]


def test_role_name_changes_excludes_env_names(config, env):
    old = {"roles": [{"name": "local"}, FILE_ROLE, {"name": "Gone"}]}
    added, removed = config.role_name_changes(["Files", "New"], old)
    assert (added, removed) == ({"New"}, {"Gone"})
    added, removed = config.role_name_changes(["local", "Files", "Gone"], {"roles": [FILE_ROLE, {"name": "Gone"}]})
    assert (added, removed) == (set(), set())


def test_role_name_changes_without_env_is_unchanged(config):
    added, removed = config.role_name_changes(["A", "B"], {"roles": [{"name": "B"}, {"name": "C"}]})
    assert (added, removed) == ({"A"}, {"C"})


def test_file_config_excludes_env_roles(config, env):
    write(config, {"roles": [FILE_ROLE]})
    exported = config.file_config()
    assert names(exported) == ["Files"]
    assert SECRET not in json.dumps(exported)


def test_readonly_config_still_overlays(config, env, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    monkeypatch.setattr(config, "is_config_writable", lambda: False)
    assert names(config.load_config(force_reload=True)) == ["local", "Files"]
    with pytest.raises(PermissionError):
        config.save_config(config.load_config())


def test_env_change_takes_effect_on_next_read_without_cache_reset(config, env, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    assert names(config.load_config(force_reload=True)) == ["local", "Files"]
    monkeypatch.setenv("S3_2_NAME", "second")
    monkeypatch.setenv("S3_2_ACCESS_KEY_ID", "AK2")
    monkeypatch.setenv("S3_2_SECRET_ACCESS_KEY", "SK2-value-1234")
    assert names(config.load_config()) == ["local", "second", "Files"]
    monkeypatch.setenv("S3MANAGER_COMPAT", "off")
    assert names(config.load_config()) == ["Files"]


UNNUMBERED = {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "unnumbered-secret-value"}


def test_save_keeps_untouched_placeholder_hidden_by_env_default(config, monkeypatch):
    write(config, {"roles": [PLACEHOLDER, FILE_ROLE]})
    for key, value in UNNUMBERED.items():
        monkeypatch.setenv(key, value)
    loaded = config.load_config(force_reload=True)
    assert loaded["roles"][0]["description"] == "Set by environment variables (unnumbered)"
    # The SPA sends file roles only; a load -> save round trip carries the env role.
    for payload_roles in ([FILE_ROLE, {"name": "New", "type": "default"}], loaded["roles"]):
        config.save_config({**loaded, "roles": payload_roles})
        saved = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
        assert saved["roles"][0] == PLACEHOLDER
        assert "unnumbered-secret-value" not in config.CONFIG_FILE.read_text(encoding="utf-8")


def test_save_without_placeholder_does_not_invent_one(config, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    for key, value in UNNUMBERED.items():
        monkeypatch.setenv(key, value)
    config.save_config(config.load_config(force_reload=True))
    assert names(json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))) == ["Files"]
