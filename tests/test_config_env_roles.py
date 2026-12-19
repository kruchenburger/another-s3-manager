"""Config publication of s3manager environment roles (spec 2.2, 2.3)."""

import json
import logging

import pytest

from another_s3_manager.access import users
from tests.configuration.stored_config import rows
from tests.settings_store import import_settings, merge_update, own_settings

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


def test_loaded_settings_and_file_stay_without_env_roles(config, env):
    write(config, {"roles": [FILE_ROLE]})
    loaded = config.load_config(force_reload=True)
    loaded["roles"].append({"name": "mutated"})
    assert names(config._managed.config) == ["Files"]
    assert names(config.load_config()) == ["local", "Files"]
    assert "local" not in config.CONFIG_FILE.read_text(encoding="utf-8")


def test_default_config_has_no_placeholder_when_env_roles(config, env, monkeypatch):
    assert config._get_default_config()["roles"] == []
    for key in ENV:
        monkeypatch.delenv(key)
    assert config._get_default_config()["roles"] == [PLACEHOLDER]


def test_a_first_start_without_a_file_shows_only_env_roles(config, env, monkeypatch):
    config.CONFIG_FILE.unlink()
    import_settings(monkeypatch)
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
        "role 'local' is defined in the configuration and by environment variables (S3_1_*); rename or remove one"
    )
    # Never applied, and every read keeps refusing.
    assert config._managed is None and names(previous) == ["local", "Files"]
    with pytest.raises(config.ConfigInvalid):
        config.load_config()


def test_a_save_stores_no_env_role(config, env, caplog, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    import_settings(monkeypatch)
    actor = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    with caplog.at_level(logging.INFO):
        config.publish_web_update({**as_shown(config), "max_client_load": 7}, actor=actor, expected_generation=None)
    saved = rows()[2]
    assert names(json.loads(saved)["config"]) == ["Files"] and json.loads(saved)["config"]["max_client_load"] == 7
    assert SECRET not in saved and "smokeadmin" not in saved
    assert SECRET not in caplog.text


def test_merge_update_drops_unchanged_env_role(config, env):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    payload_role = {k: v for k, v in old["roles"][0].items() if k != "secret_access_key"}
    payload_role["managed_by_env"] = True
    result = merge_update({"roles": [payload_role, FILE_ROLE]}, old)
    assert names(result) == ["Files"]


@pytest.mark.parametrize("secret", [None, "", "***REDACTED***"])
def test_merge_update_accepts_env_role_as_get_shows_it(config, env, secret):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    payload_role = {k: v for k, v in old["roles"][0].items() if k != "secret_access_key"}
    if secret is not None:
        payload_role["secret_access_key"] = secret
    result = merge_update({"roles": [payload_role, FILE_ROLE]}, old)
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
        merge_update({"roles": [edited, FILE_ROLE]}, old)
    assert str(caught.value) == (
        "Role 'local' is set by environment variables and can't be changed here. Change S3_1_* and restart."
    )


def test_merge_update_omitted_roles_keep_file_roles_only(config, env):
    write(config, {"roles": [FILE_ROLE]})
    old = config.load_config(force_reload=True)
    assert names(merge_update({}, old)) == ["Files"]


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
    exported = own_settings()
    assert names(exported) == ["Files"]
    assert SECRET not in json.dumps(exported)


@pytest.mark.parametrize("mode", ["managed", "database"])
def test_both_modes_overlay_env_roles(config, env, monkeypatch, mode):
    write(config, {"roles": [FILE_ROLE]})
    if mode == "database":
        import_settings(monkeypatch)
    for read in (config.load_config, config.current_config):
        assert names(read()) == ["local", "Files"]


def test_env_change_takes_effect_on_next_read_without_cache_reset(config, env, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    assert names(config.load_config(force_reload=True)) == ["local", "Files"]
    monkeypatch.setenv("S3_2_NAME", "second")
    monkeypatch.setenv("S3_2_ACCESS_KEY_ID", "AK2")
    monkeypatch.setenv("S3_2_SECRET_ACCESS_KEY", "SK2-value-1234")
    assert names(config.load_config()) == ["local", "second", "Files"]
    monkeypatch.setenv("S3MANAGER_COMPAT", "off")
    assert names(config.load_config()) == ["Files"]


def as_shown(config):
    """The settings as GET shows them: environment roles included, every secret left out."""
    settings = dict(config.load_config(force_reload=True))
    hidden = config.ROLE_SECRET_FIELDS
    return {**settings, "roles": [{k: v for k, v in role.items() if k not in hidden} for role in settings["roles"]]}


UNNUMBERED = {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "unnumbered-secret-value"}


def test_save_keeps_untouched_placeholder_hidden_by_env_default(config, monkeypatch):
    write(config, {"roles": [PLACEHOLDER, FILE_ROLE]})
    import_settings(monkeypatch)
    actor = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    for key, value in UNNUMBERED.items():
        monkeypatch.setenv(key, value)
    loaded = as_shown(config)
    assert loaded["roles"][0]["description"] == "Set by environment variables (unnumbered)"
    # The SPA sends file roles only; a load -> save round trip carries the env role.
    for payload_roles in ([FILE_ROLE, {"name": "New", "type": "default"}], loaded["roles"]):
        config.publish_web_update({**loaded, "roles": payload_roles}, actor=actor, expected_generation=None)
        saved = json.loads(rows()[2])["config"]
        assert PLACEHOLDER in saved["roles"]
        assert "unnumbered-secret-value" not in rows()[2]


def test_save_without_placeholder_does_not_invent_one(config, monkeypatch):
    write(config, {"roles": [FILE_ROLE]})
    import_settings(monkeypatch)
    actor = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    for key, value in UNNUMBERED.items():
        monkeypatch.setenv(key, value)
    changed = {**as_shown(config), "max_client_load": 7}
    config.publish_web_update(changed, actor=actor, expected_generation=None)
    assert names(json.loads(rows()[2])["config"]) == ["Files"]
