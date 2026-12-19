import builtins
import importlib
import json
import os
import sys
from pathlib import Path

import pytest

from another_s3_manager import access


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


def test_load_config_creates_default_when_missing(tmp_path):
    config = reload_config()
    config.CONFIG_FILE = Path(os.environ["S3_FILE_MANAGER_CONFIG"])

    config.CONFIG_FILE.write_text(json.dumps({"roles": []}))
    if config.CONFIG_FILE.exists():
        config.CONFIG_FILE.unlink()
    config._config_cache = {}
    config._config_mtime = 0

    data = config.load_config(force_reload=True)
    assert "roles" in data
    assert "current_role" not in data  # current_role is no longer stored in config


def test_invalid_allowlist_rejected_on_reload_before_publication():
    config = reload_config()
    previous = config.load_config(force_reload=True)
    raw = '{"roles":[{"name":"Reports","type":"default","allowed_buckets":"team-data"}]}'
    config.CONFIG_FILE.write_text(raw, encoding="utf-8")

    with pytest.raises(config.ConfigInvalid, match="Reports.*allowed_buckets"):
        config.load_config(force_reload=True)
    assert config._config_cache == previous
    assert config.CONFIG_FILE.read_text(encoding="utf-8") == raw


def test_invalid_allowlist_rejected_on_direct_save():
    config = reload_config()
    candidate = config.load_config(force_reload=True)
    before = config.CONFIG_FILE.read_bytes()
    candidate["roles"][0]["allowed_buckets"] = ["team-data", " team-data "]

    with pytest.raises(ValueError, match="Default.*allowed_buckets"):
        config.save_config(candidate)
    assert config.CONFIG_FILE.read_bytes() == before
    assert "allowed_buckets" not in config.load_config()["roles"][0]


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
    config.save_config({"roles": [{**role, **fields}]})
    assert config.load_config(force_reload=True)["roles"] == [{**role, **loaded}]
    assert json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))["roles"] == [{**role, **fields}]
    access.require_bucket("Reports", "any-bucket", {"is_admin": True}, config.load_config())


def test_a_schema_version_in_the_file_does_not_change_what_its_empty_list_means():
    config = reload_config()
    role = {"name": "Reports", "type": "default", "allowed_buckets": []}
    config.CONFIG_FILE.write_text(json.dumps({"schema_version": 2, "roles": [role]}), encoding="utf-8")
    assert config.load_config(force_reload=True)["roles"][0]["allowed_buckets"] is None


def test_reading_an_empty_list_as_every_bucket_leaves_the_shared_file_content_alone():
    config = reload_config()
    config.save_config({"roles": [{"name": "Reports", "type": "default", "allowed_buckets": []}]})
    assert config.current_config()["roles"][0]["allowed_buckets"] is None
    assert config.load_config()["roles"][0]["allowed_buckets"] is None
    assert config._config_cache["roles"][0]["allowed_buckets"] == []


def test_allowlist_normalized_on_reload_and_save():
    config = reload_config()
    role = {"name": "Reports", "type": "default", "allowed_buckets": [" Team-Data "]}
    config.CONFIG_FILE.write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    assert config.load_config(force_reload=True)["roles"][0]["allowed_buckets"] == ["team-data"]

    config.save_config({"roles": [role]})
    saved = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
    assert saved["roles"][0]["allowed_buckets"] == ["team-data"]
    assert role["allowed_buckets"] == [" Team-Data "]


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
    config._config_cache = {}
    config._config_mtime = 0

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
    config._config_cache = {}
    config._config_mtime = 0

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
    config._config_cache = {}
    config._config_mtime = 0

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
    config._config_cache = {}
    config._config_mtime = 0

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
    config._config_cache = {}
    config._config_mtime = 0

    loaded = config.load_config(force_reload=True)
    assert loaded["roles"] == []
    assert loaded.get("items_per_page") == 200  # preserved, harmless


def test_get_default_config_respects_env(monkeypatch):
    monkeypatch.setenv("MAX_FILE_SIZE", str(10 * 1024 * 1024))

    config = reload_config()
    defaults = config._get_default_config()
    assert defaults["max_file_size"] == 10 * 1024 * 1024


def test_is_config_writable_true(tmp_path):
    config = reload_config()
    config.CONFIG_FILE = tmp_path / "config.json"
    config.CONFIG_FILE.write_text("{}")
    assert config.is_config_writable() is True


def test_is_config_writable_false(monkeypatch, tmp_path):
    config = reload_config()
    config.CONFIG_FILE = tmp_path / "config.json"
    config.CONFIG_FILE.write_text("{}")

    real_open = builtins.open

    def fail_open(file, mode="r", *args, **kwargs):
        if str(file) == str(config.CONFIG_FILE) and "a" in mode:
            raise PermissionError("Read-only")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fail_open)
    assert config.is_config_writable() is False


def test_save_config_writes_file(tmp_path):
    config = reload_config()
    config.CONFIG_FILE = tmp_path / "config.json"

    data = {"sample": "value"}
    config.save_config(data)
    saved = json.loads(config.CONFIG_FILE.read_text())
    assert saved["sample"] == "value"


def test_save_config_raises_when_read_only(monkeypatch, tmp_path):
    config = reload_config()
    config.CONFIG_FILE = tmp_path / "config.json"
    config.CONFIG_FILE.write_text("{}")

    monkeypatch.setattr("another_s3_manager.config.is_config_writable", lambda: False)
    with pytest.raises(PermissionError):
        config.save_config({"sample": "value"})


def test_get_config_value_returns_value():
    config = reload_config()
    data = config.load_config(force_reload=True)
    data["max_client_load"] = 123
    config.save_config(data)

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


def test_is_config_writable_creates_missing_directory(tmp_path):
    config = reload_config()
    target = tmp_path / "nested" / "config.json"
    if target.exists():
        target.unlink()
    config.CONFIG_FILE = target
    assert config.is_config_writable() is True
    assert target.parent.exists()


def test_is_config_writable_handles_permission_error(monkeypatch, tmp_path):
    config = reload_config()
    target = tmp_path / "denied" / "config.json"
    config.CONFIG_FILE = target

    def fail_mkdir(self, *args, **kwargs):
        raise PermissionError("no access")

    monkeypatch.setattr(Path, "mkdir", fail_mkdir)
    assert config.is_config_writable() is False


def test_get_config_value_env_invalid_int(monkeypatch):
    monkeypatch.setenv("BROKEN_INT", "not-an-int")
    config = reload_config()
    value = config.get_config_value("missing", default=7, env_var="BROKEN_INT")
    assert value == 7


def test_is_config_writable_handles_write_failure(monkeypatch, tmp_path):
    config_module = reload_config()
    config_file = tmp_path / "config.json"
    monkeypatch.setattr(config_module, "CONFIG_FILE", config_file)

    if config_file.exists():
        config_file.unlink()

    monkeypatch.setattr(config_module, "_can_write_test_file", lambda path: False)

    assert config_module._can_write_test_file(config_file.parent / ".write_test") is False
    assert config_file.exists() is False

    assert config_module.is_config_writable() is False


def test_can_write_test_file_handles_errors():
    config_module = reload_config()

    class FakePath:
        def write_text(self, data):
            raise PermissionError("no write")

        def unlink(self):  # pragma: no cover - should not be called
            raise AssertionError("should not unlink")

    assert config_module._can_write_test_file(FakePath()) is False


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
    config_module._config_cache = {}
    config_module._config_mtime = 0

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
    config_module._config_cache = {}
    config_module._config_mtime = 0

    loaded = config_module.load_config(force_reload=True)
    assert loaded["mcp_summary_max_keys"] == 50_000
    assert loaded["mcp_summary_prefix_scan_pages"] == 20
    assert loaded["mcp_list_page_size"] == 1000


# ---------------------------------------------------------------------------
# Concurrency: _config_cache reload must be atomic (R001 moved every request
# onto a worker-thread pool, so a reader hitting load_config() mid-reload is
# now a real scenario, not a theoretical one).
# ---------------------------------------------------------------------------


def test_load_config_reload_never_exposes_partially_migrated_dict(monkeypatch, tmp_path):
    """No reader may ever observe `_config_cache` bound to a dict that's
    missing a migration-added key.

    This instruments the interpreter with `sys.settrace` and records every
    DISTINCT dict object the module global `_config_cache` is ever bound to
    while `load_config(force_reload=True)` runs on a legacy config file
    (missing `mcp_enabled`, a migration-added key). A 'line' trace event
    fires at every source-line boundary in every frame entered during the
    call — not just `load_config`'s own frame, so it also sees the rebind
    performed inside `_save_config_internal` — and we read the module
    global directly (not `frame.f_globals`), so it doesn't matter which
    function performs the assignment. This deterministically observes
    every rebind the name ever goes through; it does not depend on thread
    scheduling or an injected `time.sleep` widening a race window by luck.

    Why the previous version of this test was theatre (see fix-round-1 in
    the concurrent-caches report): it ran 8 reader threads busy-polling
    `_config_cache` while `_migrate_config` was wrapped to `time.sleep(0.1)`
    AFTER it returned. But by the time that sleep runs, migration has
    already finished — the actual unsafe window in the pre-fix code (raw
    dict published, then mutated in place by `_migrate_config`) is a few
    bytecodes wide and closes long before the injected sleep ever starts.
    The reviewer proved this passes on both the buggy and the fixed code
    (0 false observations across ~16M reads over 5 runs).

    This version instead observes the global directly, deterministically,
    on every line boundary: on the pre-fix code, `_config_cache =
    json.load(f)` publishes the raw dict to the global BEFORE
    `_migrate_config()` mutates it in place, so the very next executed
    line after that assignment already reveals `_config_cache` as the raw,
    unmigrated dict — captured every single time, not probabilistically.
    On the fixed code, `_config_cache` is only ever rebound to
    `new_config` (in `load_config`) or `config` (in
    `_save_config_internal`) AFTER `_migrate_config` has already completed
    on that same local object, so every recorded binding is already fully
    migrated.

    Verified by temporarily reverting config.py's publish-then-migrate
    ordering and re-running this exact test: it fails (see fix-round-1 in
    the concurrent-caches report for the pasted output). Restored, it
    passes.
    """
    from another_s3_manager import config as config_module

    legacy = tmp_path / "config.json"
    # Deliberately missing "mcp_enabled" and friends — the migration must add them.
    legacy.write_text(json.dumps({"roles": []}))
    monkeypatch.setattr(config_module, "CONFIG_FILE", legacy)
    config_module._config_cache = {}
    config_module._config_mtime = 0

    snapshots: list[dict] = []
    last_seen_id = [None]

    def tracer(frame, event, arg):
        if event == "line":
            cache = config_module._config_cache
            if isinstance(cache, dict) and cache and id(cache) != last_seen_id[0]:
                last_seen_id[0] = id(cache)
                snapshots.append(dict(cache))
        return tracer

    old_trace = sys.gettrace()
    sys.settrace(tracer)
    try:
        loaded = config_module.load_config(force_reload=True)
    finally:
        sys.settrace(old_trace)

    assert snapshots, "trace never observed a populated _config_cache during reload — test setup is broken"
    assert all("mcp_enabled" in snap for snap in snapshots), (
        "the global _config_cache was, at some point during the reload, rebound to a dict "
        "missing a migration-added key ('mcp_enabled') — the reload is not atomic"
    )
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


def test_save_serializes_with_reload(monkeypatch, tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from copy import deepcopy

    module = reload_config()
    path = tmp_path / "config.json"
    monkeypatch.setattr(module, "CONFIG_FILE", path)
    module.save_config(module._get_default_config())
    old = deepcopy(module.load_config(force_reload=True))
    new = deepcopy(old)
    new["roles"][0]["endpoint_url"] = "http://new.test"
    read_old = threading.Event()
    release = threading.Event()
    save_attempted = threading.Event()
    original_loads = json.loads

    def paused_first_loads(text):
        result = original_loads(text)
        if not read_old.is_set():
            read_old.set()
            assert release.wait(5)
        return result

    class ObservedLock:
        def __enter__(self):
            if threading.current_thread().name.startswith("config-save"):
                save_attempted.set()
            return original_lock.__enter__()

        def __exit__(self, *args):
            return original_lock.__exit__(*args)

    original_lock = module.access.role_grants_lock
    monkeypatch.setattr(module.access, "role_grants_lock", ObservedLock())
    monkeypatch.setattr(module.json, "loads", paused_first_loads)

    def save():
        try:
            module.save_config(new)
        finally:
            # On the broken code save never acquires the lock.
            save_attempted.set()

    with (
        ThreadPoolExecutor(max_workers=1) as reader,
        ThreadPoolExecutor(max_workers=1, thread_name_prefix="config-save") as writer,
    ):
        reload_future = reader.submit(module.load_config, True)
        try:
            assert read_old.wait(5)
            save_future = writer.submit(save)
            assert save_attempted.wait(5)
            assert not save_future.done()
            assert json.loads(path.read_text()) == old
            assert module._config_cache == old
        finally:
            release.set()
        reload_future.result(timeout=5)
        save_future.result(timeout=5)

    assert json.loads(path.read_text()) == new
    assert module._config_cache == new
    assert module._config_mtime == path.stat().st_mtime_ns
    assert module.load_config() == new


def test_migration_save_can_reenter_config_lock(monkeypatch, tmp_path):
    import threading

    module = reload_config()
    path = tmp_path / "legacy.json"
    path.write_text('{"roles": []}')
    monkeypatch.setattr(module, "CONFIG_FILE", path)
    results = []
    failures = []

    def reload():
        try:
            results.append(module.load_config(force_reload=True))
        except Exception as error:
            failures.append(error)

    worker = threading.Thread(target=reload, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "Migration save deadlocked inside reload"
    assert not failures
    assert results and "mcp_enabled" in results[0]
    assert json.loads(path.read_text()) == results[0]


@pytest.mark.parametrize("dialect", ["postgresql", "mysql"])
@pytest.mark.parametrize("name", ["x" * 256, "bad\0name"])
def test_server_rejects_unstorable_file_roles_before_publication(monkeypatch, dialect, name):
    from another_s3_manager import access, database

    config = reload_config()
    previous = config.load_config(force_reload=True)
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
    assert config._config_cache == previous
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
