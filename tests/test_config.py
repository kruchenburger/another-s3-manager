import builtins
import importlib
import json
import os
import sys
from pathlib import Path

import pytest

from another_s3_manager import access
from tests.settings_store import import_settings, save_config


def reload_config():
    import another_s3_manager.config as config

    importlib.reload(config)
    return config


def test_move_max_objects_precedence(monkeypatch):
    config = reload_config()
    monkeypatch.delenv("MOVE_MAX_OBJECTS", raising=False)
    assert config.resolve_move_max_objects({}) == 50000
    monkeypatch.setenv("MOVE_MAX_OBJECTS", "12")
    assert config.resolve_move_max_objects({}) == 12
    assert config.resolve_move_max_objects({"move_max_objects": 3}) == 3
    assert config._get_default_config()["move_max_objects"] == 12


@pytest.mark.parametrize("value", [0, -1, True, "bad", 1.5])
def test_move_max_objects_rejects_invalid(value):
    with pytest.raises(ValueError):
        reload_config().resolve_move_max_objects({"move_max_objects": value})


def test_a_first_start_without_a_file_records_the_defaults(monkeypatch):
    config = reload_config()
    config.CONFIG_FILE.unlink()
    import_settings(monkeypatch)

    data = config.load_config(force_reload=True)
    assert data["roles"] == config._get_default_config()["roles"]
    assert "current_role" not in data  # current_role is no longer stored in config
    assert not config.CONFIG_FILE.exists()


@pytest.mark.parametrize("buckets", ["team-data", ["team-data", " team-data "]])
def test_invalid_allowlist_rejected_on_reload_before_publication(buckets):
    config = reload_config()
    config.load_config(force_reload=True)
    raw = json.dumps({"roles": [{"name": "Reports", "type": "default", "allowed_buckets": buckets}]})
    config.CONFIG_FILE.write_text(raw, encoding="utf-8")

    with pytest.raises(config.ConfigInvalid, match="Reports.*allowed_buckets"):
        config.load_config(force_reload=True)
    assert config._managed is None
    assert config.CONFIG_FILE.read_text(encoding="utf-8") == raw


@pytest.mark.parametrize(
    "fields,loaded",
    [
        ({}, {}),
        ({"allowed_buckets": None}, {"allowed_buckets": None}),
        # The file keeps the 1.x form, where [] is every bucket; callers get the one meaning Access knows.
        ({"allowed_buckets": []}, {"allowed_buckets": None}),
    ],
)
def test_an_unrestricted_allowlist_stays_unrestricted(fields, loaded):
    config = reload_config()
    role = {"name": "Reports", "type": "default"}
    save_config({"roles": [{**role, **fields}]})
    assert config.load_config(force_reload=True)["roles"] == [{**role, **loaded}]
    assert json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))["roles"] == [{**role, **fields}]
    access.require_bucket("Reports", "any-bucket", {"is_admin": True}, config.load_config())


def test_an_empty_list_in_a_schema_2_file_is_no_buckets():
    config = reload_config()
    role = {"name": "Reports", "type": "default", "allowed_buckets": []}
    config.CONFIG_FILE.write_text(json.dumps({"schema_version": 2, "roles": [role]}), encoding="utf-8")
    assert config.load_config(force_reload=True)["roles"][0]["allowed_buckets"] == []


def test_reading_an_empty_list_as_every_bucket_leaves_the_file_alone():
    config = reload_config()
    save_config({"roles": [{"name": "Reports", "type": "default", "allowed_buckets": []}]})
    assert config.current_config()["roles"][0]["allowed_buckets"] is None
    assert config.load_config()["roles"][0]["allowed_buckets"] is None
    assert json.loads(config.CONFIG_FILE.read_bytes())["roles"][0]["allowed_buckets"] == []


def test_allowlist_normalized_in_memory_only():
    config = reload_config()
    role = {"name": "Reports", "type": "default", "allowed_buckets": [" Team-Data "]}
    config.CONFIG_FILE.write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    assert config.load_config(force_reload=True)["roles"][0]["allowed_buckets"] == ["team-data"]
    assert json.loads(config.CONFIG_FILE.read_bytes())["roles"] == [role]


def test_load_config_uses_cache(monkeypatch):
    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])
    first = config.load_config(force_reload=True)

    def unexpected_read(*args, **kwargs):
        pytest.fail("Cache hit re-read the configuration file")

    monkeypatch.setattr(builtins, "open", unexpected_read)
    second = config.load_config()
    assert second == first
    assert second is not first
    second["roles"][0]["name"] = "changed snapshot"
    assert config.load_config() == first


def test_migrate_config_adds_missing_fields(tmp_path):
    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])
    config.CONFIG_FILE.write_text(json.dumps({"roles": []}))

    data = config.load_config(force_reload=True)
    assert "enable_lazy_loading" in data
    assert "max_file_size" in data


def test_migrate_config_splits_legacy_auto_inline(tmp_path):
    """A legacy config with auto_inline_extensions splits into the two new keys:
    preview_text_extensions inherits the legacy list verbatim; upload_inline_extensions
    is the legacy list UNIONED with the pdf+images default (zero upload-inline
    regression + restores browser-open PDFs); the legacy keys are dropped."""
    from another_s3_manager.constants import DEFAULT_UPLOAD_INLINE_EXTENSIONS

    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])
    # Mirror a customized legacy list (like a real deployment): pdf + docx + text.
    config.CONFIG_FILE.write_text(
        json.dumps({"roles": [], "auto_inline_extensions": ["pdf", "docx", "md"], "_auto_inline_seeded": True})
    )

    data = config.load_config(force_reload=True)
    # Preview keeps the legacy list exactly.
    assert data["preview_text_extensions"] == ["pdf", "docx", "md"]
    # Upload-inline preserves every legacy entry, then unions in the defaults
    # (pdf already present isn't duplicated; images are appended).
    assert data["upload_inline_extensions"][:3] == ["pdf", "docx", "md"]
    for ext in DEFAULT_UPLOAD_INLINE_EXTENSIONS:
        assert ext in data["upload_inline_extensions"]
    assert data["upload_inline_extensions"].count("pdf") == 1  # no dup
    assert "auto_inline_extensions" not in data
    assert "_auto_inline_seeded" not in data


def test_migrate_config_fresh_seeds_both_defaults(tmp_path):
    """A config with neither key gets both text-preview and upload-inline defaults."""
    from another_s3_manager.constants import (
        DEFAULT_PREVIEW_TEXT_EXTENSIONS,
        DEFAULT_UPLOAD_INLINE_EXTENSIONS,
    )

    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])
    config.CONFIG_FILE.write_text(json.dumps({"roles": []}))

    data = config.load_config(force_reload=True)
    assert data["preview_text_extensions"] == list(DEFAULT_PREVIEW_TEXT_EXTENSIONS)
    assert data["upload_inline_extensions"] == list(DEFAULT_UPLOAD_INLINE_EXTENSIONS)


def test_migrate_config_does_not_reseed_cleared_lists(tmp_path):
    """Once migrated (keys present), admin's intentional clears to [] persist."""
    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])
    config.CONFIG_FILE.write_text(
        json.dumps({"roles": [], "preview_text_extensions": [], "upload_inline_extensions": []})
    )

    data = config.load_config(force_reload=True)
    assert data["preview_text_extensions"] == []
    assert data["upload_inline_extensions"] == []


def test_load_config_tolerates_stale_items_per_page(tmp_path):
    """Phase 7 removed items_per_page, but pre-1.0 config.json files still
    contain it. The loader must keep loading (raw json.load, unknown keys
    preserved) and the API must simply ignore the key."""
    config = reload_config()
    config.CONFIG_FILE = tmp_path / "config.json"
    config.CONFIG_FILE.write_text(json.dumps({"roles": [], "items_per_page": 200}))

    loaded = config.load_config(force_reload=True)
    assert loaded["roles"] == []
    assert loaded.get("items_per_page") == 200  # preserved, harmless


def test_get_default_config_respects_env(monkeypatch):
    monkeypatch.setenv("MAX_FILE_SIZE", str(10 * 1024 * 1024))

    config = reload_config()
    defaults = config._get_default_config()
    assert defaults["max_file_size"] == 10 * 1024 * 1024


def test_get_config_value_returns_value():
    config = reload_config()
    data = config.load_config(force_reload=True)
    data["max_client_load"] = 123
    save_config(data)

    value = config.get_config_value("max_client_load", default=50)
    assert value == 123


def test_get_config_value_env_fallback(monkeypatch):
    monkeypatch.setenv("CUSTOM_VAR", "true")
    config = reload_config()
    value = config.get_config_value("missing", default=False, env_var="CUSTOM_VAR")
    assert value is True


def test_get_config_value_returns_default_when_missing():
    config = reload_config()
    value = config.get_config_value("not_there", default="fallback")
    assert value == "fallback"


def test_get_config_value_env_invalid_int(monkeypatch):
    monkeypatch.setenv("BROKEN_INT", "not-an-int")
    config = reload_config()
    value = config.get_config_value("missing", default=7, env_var="BROKEN_INT")
    assert value == 7


def test_get_config_value_env_string(monkeypatch):
    monkeypatch.setenv("STRING_VALUE", "text")
    config = reload_config()
    value = config.get_config_value("missing", default="default", env_var="STRING_VALUE")
    assert value == "text"


def test_default_config_includes_mcp_fields():
    from another_s3_manager.config import _get_default_config

    cfg = _get_default_config()
    assert cfg["mcp_enabled"] is True
    assert cfg["mcp_disable_writes"] is False
    assert cfg["mcp_text_extensions"] == []
    assert cfg["mcp_global_max_read_bytes"] == 10_485_760


def test_migrate_config_adds_mcp_fields_to_legacy_config(monkeypatch, tmp_path):
    """A legacy config.json without MCP fields should get them auto-added on load."""
    import json

    from another_s3_manager import config as config_module

    legacy = tmp_path / "config.json"
    legacy.write_text(json.dumps({"roles": [], "items_per_page": 200}))
    monkeypatch.setattr(config_module, "CONFIG_FILE", legacy)

    loaded = config_module.load_config(force_reload=True)
    assert "mcp_enabled" in loaded
    assert "mcp_disable_writes" in loaded
    assert "mcp_text_extensions" in loaded
    assert "mcp_global_max_read_bytes" in loaded
    # Verify defaults are correct, not just presence
    assert loaded["mcp_enabled"] is True
    assert loaded["mcp_disable_writes"] is False
    assert loaded["mcp_text_extensions"] == []
    assert loaded["mcp_global_max_read_bytes"] == 10_485_760


def test_default_config_includes_big_bucket_mcp_fields():
    """The four summary/list-paging keys ship in the default config template."""
    from another_s3_manager.config import _get_default_config

    cfg = _get_default_config()
    assert cfg["mcp_summary_max_keys"] == 50_000
    assert cfg["mcp_summary_prefix_scan_pages"] == 20
    assert cfg["mcp_list_page_size"] == 1000
    assert cfg["mcp_list_max_page_size"] == 10_000


def test_migrate_config_adds_big_bucket_mcp_fields(monkeypatch, tmp_path):
    """A legacy config.json without the summary/list-paging keys gets them backfilled on load."""
    from another_s3_manager import config as config_module

    legacy = tmp_path / "config.json"
    legacy.write_text(json.dumps({"roles": [], "mcp_enabled": True}))
    monkeypatch.setattr(config_module, "CONFIG_FILE", legacy)

    loaded = config_module.load_config(force_reload=True)
    assert loaded["mcp_summary_max_keys"] == 50_000
    assert loaded["mcp_summary_prefix_scan_pages"] == 20
    assert loaded["mcp_list_page_size"] == 1000


# Requests run on a worker-thread pool, so a reader can hit load_config() in the middle of a reload.


def test_load_config_reload_never_exposes_partially_migrated_dict(monkeypatch, tmp_path):
    """No reader may see `_managed` bound to settings that still miss a defaulted key.

    `sys.settrace` reads the module global at every executed line of the reload, in every frame, so
    each binding the name ever has is recorded. Deterministic: no threads, no sleeps.
    """
    from another_s3_manager import config as config_module

    legacy = tmp_path / "config.json"
    # Deliberately missing "mcp_enabled" and friends: the load must add them.
    legacy.write_text(json.dumps({"roles": []}))
    monkeypatch.setattr(config_module, "CONFIG_FILE", legacy)

    snapshots: list[dict] = []
    last_seen = [config_module._managed]

    def tracer(frame, event, arg):
        if event == "line":
            managed = config_module._managed
            if managed is not None and managed is not last_seen[0]:
                last_seen[0] = managed
                snapshots.append(dict(managed.config))
        return tracer

    old_trace = sys.gettrace()
    sys.settrace(tracer)
    try:
        loaded = config_module.load_config(force_reload=True)
    finally:
        sys.settrace(old_trace)

    assert snapshots, "trace never observed loaded settings during the reload: the test setup is broken"
    assert all("mcp_enabled" in snap for snap in snapshots)
    assert "mcp_enabled" in loaded
    assert loaded["mcp_list_max_page_size"] == 10_000


@pytest.mark.parametrize("value", ["false", 0, 1, None, [], {}])
def test_merge_role_security_fields_rejects_non_boolean(value):
    from another_s3_manager.config import merge_role_security_fields

    with pytest.raises(ValueError, match="^allow_delete must be boolean$"):
        merge_role_security_fields([{"name": "r", "allow_delete": value}], [])


def test_merge_role_security_fields_preserves_only_same_name_and_explicit_value():
    from another_s3_manager.config import merge_role_security_fields

    roles = [{"name": "kept"}, {"name": "enabled", "allow_delete": True}, {"name": "new"}]
    merge_role_security_fields(
        roles, [{"name": "kept", "allow_delete": False}, {"name": "enabled", "allow_delete": False}]
    )
    assert roles == [
        {"name": "kept", "allow_delete": False},
        {"name": "enabled", "allow_delete": True},
        {"name": "new"},
    ]


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
def test_load_warns_once_per_load_for_invalid_delete_permission(value, caplog):
    config = reload_config()
    cfg = config.load_config(force_reload=True)
    cfg["roles"][0]["allow_delete"] = value
    cfg["roles"][0]["secret_access_key"] = "never-log-this-secret"
    config.CONFIG_FILE.write_text(json.dumps(cfg), encoding="utf-8")
    caplog.clear()
    config.load_config(force_reload=True)
    config.load_config()
    warnings = [r for r in caplog.records if "allow_delete" in r.getMessage()]
    assert len(warnings) == 1
    assert warnings[0].getMessage() == "Non-boolean allow_delete for role 'Default'; deletion denied"
    assert "never-log-this-secret" not in caplog.text
    config.load_config(force_reload=True)
    assert len([r for r in caplog.records if "allow_delete" in r.getMessage()]) == 2


@pytest.mark.parametrize("value", ["false", None, 0, [], {}])
def test_merge_role_security_fields_validates_inherited_value(value):
    from another_s3_manager.config import merge_role_security_fields

    with pytest.raises(ValueError, match="^allow_delete must be boolean$"):
        merge_role_security_fields([{"name": "r"}], [{"name": "r", "allow_delete": value}])


@pytest.mark.parametrize("choice", [False, True])
def test_merge_role_security_fields_allows_explicit_repair(choice):
    from another_s3_manager.config import merge_role_security_fields

    roles = [{"name": "r", "allow_delete": choice}]
    merge_role_security_fields(roles, [{"name": "r", "allow_delete": "false"}])
    assert roles == [{"name": "r", "allow_delete": choice}]


def test_concurrent_reloads_never_publish_the_older_content(monkeypatch, tmp_path):
    """A reload that read the file before it was replaced may not win over one that read it after."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from another_s3_manager.configuration import service

    module = reload_config()
    path = tmp_path / "config.json"
    monkeypatch.setattr(module, "CONFIG_FILE", path)
    path.write_text(json.dumps({"roles": [], "max_client_load": 1}))
    read_old, release, waiting = threading.Event(), threading.Event(), threading.Event()
    original_parse = service._parse_managed

    def paused_first_parse(content):
        if not read_old.is_set():
            read_old.set()
            assert release.wait(5)
        return original_parse(content)

    class ObservedLock:
        def __enter__(self):
            if threading.current_thread().name.startswith("second"):
                waiting.set()
            return original_lock.__enter__()

        def __exit__(self, *args):
            return original_lock.__exit__(*args)

    original_lock = module.access.role_grants_lock
    monkeypatch.setattr(module.access, "role_grants_lock", ObservedLock())
    monkeypatch.setattr(service, "_parse_managed", paused_first_parse)

    with (
        ThreadPoolExecutor(max_workers=1) as first,
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="second") as second,
    ):
        old = first.submit(module.load_config, True)
        try:
            assert read_old.wait(5)
            path.write_text(json.dumps({"roles": [], "max_client_load": 22}))
            new = second.submit(module.load_config, True)
            assert waiting.wait(5)
            assert not new.done() and module._managed is None
        finally:
            release.set()
        old.result(timeout=5)
        assert new.result(timeout=5)["max_client_load"] == 22

    assert module._managed.config["max_client_load"] == 22
    assert module.load_config()["max_client_load"] == 22


@pytest.mark.parametrize("dialect", ["postgresql", "mysql"])
@pytest.mark.parametrize("name", ["x" * 256, "bad\0name"])
def test_server_rejects_unstorable_file_roles_before_publication(monkeypatch, dialect, name):
    from another_s3_manager import access, database

    config = reload_config()
    config.load_config(force_reload=True)
    raw = json.dumps({"roles": [{"name": name, "type": "default"}]})
    config.CONFIG_FILE.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(database.get_engine().dialect, "name", dialect)
    assert access.stored_name_problem("界" * 255) is None
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    if "\0" in name:
        assert str(caught.value) == "Role name contains a NUL character, which the database cannot store."
    else:
        assert (
            str(caught.value) == f"Role name '{'x' * 40}…' is 256 characters; on PostgreSQL and MySQL the limit is 255."
        )
    assert config._managed is None
    assert config.CONFIG_FILE.read_text(encoding="utf-8") == raw


def test_sqlite_loads_long_file_role_without_resolving_data_dir_recursively(monkeypatch):
    from another_s3_manager import database

    config = reload_config()
    database.reset_engine_for_tests()
    monkeypatch.delenv("DATA_DIR")
    name = "界" * 300
    config.CONFIG_FILE.write_text(json.dumps({"roles": [{"name": name, "type": "default"}]}), encoding="utf-8")
    assert config.load_config(force_reload=True)["roles"][0]["name"] == name
    assert database._engine is None
