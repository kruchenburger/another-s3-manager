"""The first start of 2.0: which authority is recorded, the one-time import, every interruption of it.

`start` is one server start from the moment the schema is at head. What happens before that, and a
whole server start, is in tests/test_startup_configuration.py.
"""

import json
import logging
import os
import stat
import sys
from contextlib import contextmanager

import pytest
from sqlalchemy import delete, event
from sqlalchemy.exc import OperationalError
from tests.configuration.stored_config import rows, write_rows
from tests.configuration.test_configuration_protection import KEY_1, KEY_2, PINNED
from tests.settings_store import sent_back
from tests.test_web_user_lifecycle import authenticate

from another_s3_manager import config, configuration, constants, control_record, database
from another_s3_manager.access import users
from another_s3_manager.configuration import document, source_file
from another_s3_manager.database import session_scope
from another_s3_manager.models import AppConfig
from another_s3_manager.schema import insert_control

SECRET = "example-only-secret"
CUSTOMER_KEY = "k" * 32
TEAM = {"name": "Team", "type": "default"}
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16, "secret_access_key": SECRET}
PRIVATE = {
    "name": "Minio",
    "type": "s3_compatible",
    "endpoint_url": "http://10.0.0.5:9000",
    "access_key_id": "id",
    "secret_access_key": SECRET,
}
VAULT = {
    **PRIVATE,
    "name": "Vault",
    "endpoint_url": "https://store.example.com",
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_VAULT",
}
FRESH, UPGRADED = control_record.FRESH, control_record.LEGACY_DATABASE
BOTH = pytest.mark.parametrize("origin", [FRESH, UPGRADED])
needs_permissions = pytest.mark.skipif(
    sys.platform == "win32" or getattr(os, "geteuid", lambda: 1)() == 0, reason="needs file permissions that apply"
)


@pytest.fixture(autouse=True)
def choice(monkeypatch):
    """Nothing is chosen by the deployment unless a test does it."""
    monkeypatch.delenv("ASM_CONFIG_MODE")
    installed(FRESH)


def installed(origin):
    """The control row as the schema step leaves it."""
    with session_scope() as session:
        session.execute(delete(AppConfig))
    with database.get_engine().begin() as connection:
        insert_control(connection, origin)


def write(*roles, **settings):
    config.CONFIG_FILE.write_text(json.dumps({"roles": list(roles), **settings}), encoding="utf-8")
    return config.CONFIG_FILE.read_bytes()


def packaged(monkeypatch, tmp_path, *roles):
    """S3_FILE_MANAGER_CONFIG names a path without a file, so 1.x reads the one inside the package."""
    mounted, package = tmp_path / "mount" / "config.json", tmp_path / "package" / "config.json"
    for path in (mounted, package):
        path.parent.mkdir()
    monkeypatch.setenv("S3_FILE_MANAGER_CONFIG", str(mounted))
    for module in (constants, config):
        monkeypatch.setattr(module, "LEGACY_CONFIG_FILE", package)
    put(package, *roles)
    return mounted, package


def put(path, *roles):
    path.write_text(json.dumps({"roles": list(roles)}), encoding="utf-8")


def restart(monkeypatch, mode=None):
    """`start` in a process that also decides again which file there is."""
    chosen = constants._resolve_config_file()
    for module in (constants, config):
        monkeypatch.setattr(module, "CONFIG_FILE", chosen)
    start(monkeypatch, mode)


def start(monkeypatch, mode=None, *, retire=True):
    """A new process: only the database, the files and the environment are what they were."""
    if mode is not None:
        monkeypatch.setenv("ASM_CONFIG_MODE", mode)
    monkeypatch.setattr(config, "_database_configuration", None)
    monkeypatch.setattr(config, "_managed", None)
    config.activate(lambda: None)
    if retire:
        config.retire_imported_source()


def control():
    with session_scope() as session:
        return control_record.parse(session.get(AppConfig, 0).control)


def generation():
    with session_scope() as session:
        return session.get(AppConfig, 0).generation


def has_document():
    with session_scope() as session:
        return session.get(AppConfig, 1) is not None


def untouched(origin=FRESH):
    """Nothing was recorded, so the next start decides again and ASM 1.8 still finds what it left."""
    return control() == control_record.new(origin) and generation() == 0 and not has_document()


def role(name):
    return next(role for role in config.load_config()["roles"] if role["name"] == name)


def refusal(monkeypatch, mode=None):
    with pytest.raises(configuration.OperatorRefusal) as caught:
        start(monkeypatch, mode)
    assert SECRET not in str(caught.value)
    return str(caught.value)


def read_only():
    config.CONFIG_FILE.chmod(stat.S_IREAD)


def backups():
    return sorted(path.name for path in config.CONFIG_FILE.parent.glob("*.migrated.bak*"))


def key_file():
    return constants.get_data_dir() / "config.key"


# --- The startup table: nothing is recorded yet ---


@BOTH
@pytest.mark.parametrize("mode", ["auto", "database"])
def test_without_a_file_the_defaults_are_stored(monkeypatch, caplog, origin, mode):
    installed(origin)
    config.CONFIG_FILE.unlink()
    users.create_user("member", "hash", allowed_roles=["Lost"], must_change_password=False)
    with caplog.at_level(logging.WARNING):
        start(monkeypatch, mode)
    assert rows()[0] == rows()[1] == (1, "bootstrap")
    assert control() == control_record.ControlRecord("database", origin)
    assert [role["name"] for role in config.load_config()["roles"]] == ["Default"]
    # An upgrade keeps its private storage, so it gets a key to sign that; a new one needs none.
    assert key_file().exists() is (origin == UPGRADED)
    assert config.storage_endpoint_policy().strict is (origin == FRESH)
    # The accounts and their grants stay, and no former role is invented.
    assert users.get_user_by_username("member")["allowed_roles"] == ["Lost"]
    assert ("there is no configuration file" in caplog.text) is (origin == UPGRADED)


@BOTH
@pytest.mark.parametrize("mode", ["auto", "database"])
def test_a_writable_file_is_imported_once(monkeypatch, origin, mode):
    installed(origin)
    content = write({**TEAM, "allowed_buckets": []}, KEYED, max_client_load=7)
    start(monkeypatch, mode)
    recorded = control()
    assert (recorded.mode, recorded.origin) == ("database", origin)
    assert recorded.source == {
        "kind": "legacy-file",
        "sha256": source_file.digest(content),
        "retirement": "retired",
    }
    loaded = config.load_config()
    assert loaded.authority == ("database", 1) and loaded["max_client_load"] == 7
    # In a 1.x file an empty list is every bucket.
    assert role("Team")["allowed_buckets"] is None
    assert role("Keyed")["secret_access_key"] == SECRET
    assert SECRET not in rows()[2]
    assert config.storage_endpoint_policy().strict is (origin == FRESH)
    # The file is renamed as it was, and the next start has nothing to import.
    assert not config.CONFIG_FILE.exists() and backups() == ["config.json.migrated.bak"]
    assert config.CONFIG_FILE.with_name("config.json.migrated.bak").read_bytes() == content
    stored = rows()
    start(monkeypatch)
    assert rows() == stored


def test_a_schema_2_file_keeps_no_buckets(monkeypatch):
    write({**TEAM, "allowed_buckets": []}, schema_version=2)
    start(monkeypatch)
    assert role("Team")["allowed_buckets"] == []


@needs_permissions
@BOTH
@pytest.mark.parametrize("mode", ["auto", "managed"])
def test_a_read_only_file_is_followed(monkeypatch, origin, mode):
    installed(origin)
    content = write(TEAM, PRIVATE)
    read_only()
    start(monkeypatch, mode)
    assert control() == control_record.ControlRecord("managed", origin)
    assert not has_document() and not key_file().exists()
    loaded = config.load_config()
    assert loaded.authority.mode == "managed" and len(loaded["roles"]) == 2
    assert config.storage_endpoint_policy().strict is (origin == FRESH)
    assert config.CONFIG_FILE.read_bytes() == content and backups() == []


def test_managed_mode_can_be_chosen_for_a_writable_file(monkeypatch):
    content = write(TEAM)
    start(monkeypatch, "managed")
    assert control().mode == "managed" and not has_document()
    assert config.CONFIG_FILE.read_bytes() == content


@needs_permissions
@BOTH
def test_database_mode_imports_a_read_only_file_and_never_touches_it(monkeypatch, caplog, origin):
    installed(origin)
    content = write(TEAM)
    read_only()
    start(monkeypatch, "database")
    assert control().mode == "database" and control().source["retirement"] == "kept"
    assert config.CONFIG_FILE.read_bytes() == content and backups() == []
    assert stat.S_IMODE(config.CONFIG_FILE.stat().st_mode) == stat.S_IREAD
    assert "is read-only, so it stays where it is" in caplog.text and "could not be retired" not in caplog.text
    stored = rows()
    start(monkeypatch)  # the variable is still set
    assert rows() == stored and role("Team")
    # Writable later, for example as another kind of mount: it is still the operator's file.
    config.CONFIG_FILE.chmod(0o644)
    start(monkeypatch, "auto")
    assert rows() == stored and control().source["retirement"] == "kept"
    assert config.CONFIG_FILE.read_bytes() == content and backups() == []
    assert stat.S_IMODE(config.CONFIG_FILE.stat().st_mode) == 0o644


@BOTH
def test_managed_mode_needs_its_file(monkeypatch, origin):
    installed(origin)
    config.CONFIG_FILE.unlink()
    assert refusal(monkeypatch, "managed").startswith("Managed mode")
    assert untouched(origin)


INVALID = {
    "syntax": "{broken",
    "roles": '{"roles": 1}',
    "buckets": json.dumps({"roles": [{**TEAM, "allowed_buckets": "all"}]}),
    "setting": json.dumps({"roles": [TEAM], "mcp_oauth": {"enabled": "maybe"}}),
    "reference": json.dumps({"roles": [{**KEYED, "secret_access_key": "${STORE_SECRET}"}]}),
    "redacted": json.dumps({"schema_version": 2, "redacted": True, "roles": [TEAM]}),
    "version": json.dumps({"schema_version": 3, "roles": [TEAM]}),
    "limit": json.dumps({"schema_version": 2, "roles": [TEAM], "max_file_size": 12}),
    "unsafe-encryption": json.dumps({"roles": [{**VAULT, "endpoint_url": "http://store.example.com"}]}),
}


@BOTH
@pytest.mark.parametrize("mode", ["auto", "database"])
@pytest.mark.parametrize("case", list(INVALID))
def test_an_invalid_file_is_never_imported(monkeypatch, origin, mode, case):
    installed(origin)
    monkeypatch.setenv("STORE_SECRET", SECRET)
    config.CONFIG_FILE.write_text(INVALID[case], encoding="utf-8")
    message = refusal(monkeypatch, mode)
    assert "cannot be imported" in message and "Nothing was imported" in message
    assert untouched(origin) and not key_file().exists()
    assert config.CONFIG_FILE.read_text(encoding="utf-8") == INVALID[case] and backups() == []
    # The corrected file is imported with what the schema step recorded about this installation.
    write(TEAM)
    start(monkeypatch)
    assert control().origin == origin and role("Team")


def test_an_import_names_the_invalid_setting_and_normalizes_the_others(monkeypatch):
    write(TEAM, schema_version=2, password_min_length="12", mcp_list_page_size="many")
    assert "cannot be imported: mcp_list_page_size must be 1..10000" in refusal(monkeypatch)
    write(TEAM, schema_version=2, password_min_length="12")
    start(monkeypatch)
    assert config.load_config()["password_min_length"] == 12


def test_a_1x_import_keeps_the_values_1_8_worked_with_and_the_page_saves_them(app_client, monkeypatch, caplog):
    write(TEAM, move_max_objects=0)
    assert "cannot be imported: move_max_objects has a value that ASM 1.8 could not use" in refusal(monkeypatch)
    carried = {
        "max_file_size": 512,
        "max_client_load": 300_000,
        "password_min_length": 60,
        "mcp_list_page_size": 20_000,
    }
    write(TEAM, **{**carried, "max_file_size": "512"}, presigned_url_max_ttl=600)
    with caplog.at_level(logging.WARNING):
        start(monkeypatch)
    notes = [record.getMessage() for record in caplog.records if "ASM 1.8" in record.getMessage()]
    assert notes == [
        "max_file_size is 512, as ASM 1.8 used it. The file has another value or none.",
        "presigned_url_default_ttl is 600, as ASM 1.8 used it. The file has another value or none.",
    ]

    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    headers = authenticate(app_client, boss)
    body = sent_back(app_client.get("/api/config").json())
    assert carried.items() <= body.items()
    saved = app_client.post("/api/config", json={**body, "disable_deletion": True}, headers=headers)
    assert saved.status_code == 200, saved.text
    stored = config.load_config()
    assert carried.items() <= stored.items() and stored["disable_deletion"] is True
    assert config.resolve_presigned_ttls(stored) == (600, 600)
    # Another value outside the range is still refused.
    refused = app_client.post("/api/config", json={**body, "max_file_size": 513}, headers=headers)
    assert refused.status_code == 400 and "max_file_size" in refused.text


def test_an_incomplete_role_is_imported_as_unavailable_and_completed_on_the_page(app_client, monkeypatch, caplog):
    """1.8 starts with such a role too, and only that role fails."""
    incomplete = {key: value for key, value in KEYED.items() if key != "secret_access_key"}
    write(TEAM, incomplete)
    with caplog.at_level(logging.WARNING):
        start(monkeypatch)
    (note,) = [record.getMessage() for record in caplog.records if "role 'Keyed'" in record.getMessage()]
    assert "is imported, but it can't be used: " in note

    (reported,) = config.console().status()["unavailable_roles"]
    assert (reported["role"], reported["code"]) == ("Keyed", "ROLE_CONFIGURATION_INVALID")
    assert reported["reason"] in note

    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    headers = authenticate(app_client, boss)
    page = app_client.get("/api/config").json()
    team, keyed = page["roles"]
    assert team["available"] and not keyed["available"] and keyed["unavailable_reason"] == reported["reason"]
    body = sent_back(page)
    body["roles"][1]["secret_access_key"] = SECRET
    saved = app_client.post("/api/config", json=body, headers=headers)
    assert saved.status_code == 200, saved.text
    assert all(role["available"] for role in app_client.get("/api/config").json()["roles"])
    assert config.console().status()["unavailable_roles"] == [] and role("Keyed")["secret_access_key"] == SECRET


def test_a_file_with_references_names_managed_mode(monkeypatch):
    config.CONFIG_FILE.write_text(INVALID["reference"], encoding="utf-8")
    assert "Select managed mode, or explicitly export resolved credentials" in refusal(monkeypatch)


@needs_permissions
@pytest.mark.parametrize("mode", ["auto", "database", "managed"])
def test_an_unreadable_file_is_neither_missing_nor_read_only(monkeypatch, mode):
    write(TEAM)
    config.CONFIG_FILE.chmod(0)
    refusal(monkeypatch, mode)
    assert untouched()


@pytest.mark.sqlite_only
def test_a_directory_in_place_of_the_file_is_unreadable(tmp_path):
    assert source_file.inspect(tmp_path).state == "unreadable"


@pytest.mark.parametrize("mode", ["", "auto"])
def test_an_unknown_mode_is_refused(monkeypatch, mode):
    assert "ASM_CONFIG_MODE must be auto, database or managed" in refusal(monkeypatch, "files")
    start(monkeypatch, mode)  # both are the default
    assert control().mode == "database"


# --- The startup table: an authority is recorded ---


@pytest.mark.parametrize("mode", ["auto", "database"])
@pytest.mark.parametrize("file", ["missing", "valid", "invalid"])
def test_a_stored_configuration_ignores_the_file(monkeypatch, mode, file):
    write(TEAM)
    start(monkeypatch)
    stored = rows()
    content = {"valid": json.dumps({"roles": [KEYED]}), "invalid": "{broken"}.get(file)
    if content is not None:
        config.CONFIG_FILE.write_text(content, encoding="utf-8")
    start(monkeypatch, mode)
    assert rows() == stored and [role["name"] for role in config.load_config()["roles"]] == ["Team"]
    assert ("SOURCE_IGNORED" in config.source_warnings()) is (content is not None)
    if content is not None:
        # It isn't the imported file, so it stays where somebody put it.
        assert config.CONFIG_FILE.read_text(encoding="utf-8") == content


@needs_permissions
def test_a_stored_configuration_and_a_read_only_file_are_ambiguous(monkeypatch):
    write(TEAM)
    start(monkeypatch)
    write(KEYED)
    read_only()
    assert refusal(monkeypatch) == (
        "The configuration file is read-only, but this database uses database mode. Set ASM_CONFIG_MODE=database to "
        "ignore it, or stop ASM and switch to managed mode: asm config switch-mode managed --from "
        f"{config.CONFIG_FILE}"
    )
    start(monkeypatch, "database")
    assert role("Team")


def test_the_file_inside_the_package_is_imported_once(monkeypatch, tmp_path):
    mounted, package = packaged(monkeypatch, tmp_path, TEAM, KEYED)
    restart(monkeypatch)
    assert control().source["kind"] == "package-file" and control().source["retirement"] == "retired"
    assert not package.exists() and role("Keyed")["secret_access_key"] == SECRET
    # The plaintext that stays is the backup beside the package file.
    assert config.source_warnings() == ["PLAINTEXT_BACKUP"]
    stored = rows()
    # A new image brings its own file. Nobody selected it, so it is neither ignored nor ambiguous.
    put(package, {**TEAM, "name": "Other"})
    package.chmod(stat.S_IREAD)
    restart(monkeypatch)
    assert rows() == stored and config.CONFIG_FILE == mounted
    assert role("Team") and "SOURCE_IGNORED" not in config.source_warnings()


def test_an_installation_managed_by_the_package_file_keeps_it(monkeypatch, tmp_path):
    mounted, package = packaged(monkeypatch, tmp_path, TEAM)
    restart(monkeypatch, "managed")
    assert control() == control_record.ControlRecord("managed", FRESH, {"kind": "package-file"})
    restart(monkeypatch)
    assert config.CONFIG_FILE == package and role("Team")
    # As the startup warning asks: the operator moves the file to the configured path.
    put(mounted, KEYED)
    restart(monkeypatch)
    assert config.CONFIG_FILE == mounted and role("Keyed")
    assert control() == control_record.ControlRecord("managed", FRESH)
    # From then on the old file never comes back.
    mounted.unlink()
    restart(monkeypatch)
    with pytest.raises(configuration.ConfigInvalid):
        config.load_config()


@pytest.mark.parametrize("configured", [None, "{broken"], ids=["absent", "broken"])
def test_the_package_file_may_be_away_for_a_start(monkeypatch, tmp_path, configured):
    """Only a usable file at the configured path proves that the operator moved it."""
    mounted, package = packaged(monkeypatch, tmp_path, TEAM)
    restart(monkeypatch, "managed")
    remembered = control()
    content = package.read_bytes()
    package.unlink()
    if configured is not None:
        mounted.write_text(configured, encoding="utf-8")
    restart(monkeypatch)
    with pytest.raises(configuration.ConfigInvalid):
        config.load_config()
    assert control() == remembered
    mounted.unlink(missing_ok=True)
    package.write_bytes(content)
    restart(monkeypatch)
    assert config.CONFIG_FILE == package and role("Team") and control() == remembered


def test_a_lost_managed_file_is_never_replaced_by_the_package_file(monkeypatch, tmp_path):
    mounted, package = packaged(monkeypatch, tmp_path, KEYED)
    put(mounted, TEAM)
    restart(monkeypatch, "managed")
    assert control() == control_record.ControlRecord("managed", FRESH) and role("Team")
    mounted.unlink()
    restart(monkeypatch)
    assert config.CONFIG_FILE == mounted
    with pytest.raises(configuration.ConfigInvalid):
        config.load_config()
    put(mounted, TEAM)
    assert role("Team")


@pytest.mark.parametrize("file", ["missing", "valid"])
@pytest.mark.parametrize(("recorded", "requested"), [("database", "managed"), ("managed", "database")])
def test_another_mode_than_the_recorded_one_needs_the_console(monkeypatch, recorded, requested, file):
    write(TEAM)
    start(monkeypatch, recorded)
    before = control(), generation(), has_document()
    if file == "missing":
        config.CONFIG_FILE.unlink(missing_ok=True)
    else:
        write(KEYED)
    assert refusal(monkeypatch, requested) == (
        f"ASM_CONFIG_MODE={requested} differs from the recorded mode, {recorded}. Set ASM_CONFIG_MODE={recorded}. "
        f"To really change the mode, stop ASM and run: asm config switch-mode {requested} --from "
        f"{config.CONFIG_FILE if requested == 'managed' else 'FILE'}"
    )
    assert (control(), generation(), has_document()) == before


@pytest.mark.parametrize("mode", ["auto", "managed"])
@pytest.mark.parametrize("content", [None, "{broken"], ids=["missing", "invalid"])
def test_managed_mode_never_falls_back(monkeypatch, mode, content):
    """The process lives and answers with the reason; nothing is stored, and a repair needs no restart."""
    write(TEAM)
    start(monkeypatch, "managed")
    if content is None:
        config.CONFIG_FILE.unlink()
    else:
        config.CONFIG_FILE.write_text(content, encoding="utf-8")
    start(monkeypatch, mode)
    with pytest.raises(configuration.ConfigInvalid) as error:
        config.load_config()
    assert str(config.CONFIG_FILE) not in error.value.public_message()  # the web and MCP answer
    assert control().mode == "managed" and not has_document()
    assert config.CONFIG_FILE.exists() is (content is not None)
    write(KEYED)
    assert role("Keyed")


def rows_that_do_not_fit():
    pinned = json.dumps(PINNED)
    mode = {name: control_record.ControlRecord(name, FRESH).dump() for name in ("database", "managed")}
    marked = control_record.ControlRecord("database", FRESH, downgrade_target="c180a001").dump()
    return {
        "database-without-document": lambda: write_rows(None),
        "managed-with-document": lambda: write_rows(pinned, control=mode["managed"]),
        "uninitialized-with-document": lambda: write_rows(pinned, control=control_record.new(FRESH).dump()),
        "unknown-schema": lambda: write_rows(json.dumps({**PINNED, "schema_version": 3})),
        "broken-document": lambda: write_rows("{"),
        "different-generations": lambda: write_rows(pinned, generation=2, document_generation=1),
        "unknown-control": lambda: write_rows(pinned, control=mode["database"].replace('"format":1', '"format":2')),
        "downgrading": lambda: write_rows(pinned, control=marked),
    }


@pytest.mark.parametrize("mode", ["auto", "database", "managed"])
@pytest.mark.parametrize("case", list(rows_that_do_not_fit()))
def test_rows_that_do_not_fit_are_never_repaired_from_the_file(monkeypatch, case, mode):
    content = write(TEAM)
    rows_that_do_not_fit()[case]()
    with session_scope() as session:
        before = [(row.id, row.generation, row.control, row.document) for row in session.query(AppConfig)]
    with pytest.raises((configuration.ConfigInvalid, configuration.DocumentError)):
        start(monkeypatch, mode)
        config.load_config()
    with session_scope() as session:
        assert [(row.id, row.generation, row.control, row.document) for row in session.query(AppConfig)] == before
    assert config.CONFIG_FILE.read_bytes() == content


# --- The key table ---


def test_managed_mode_ignores_the_configuration_key(monkeypatch):
    monkeypatch.setenv("ASM_CONFIG_KEY", "not a key")
    write(TEAM, PRIVATE)
    start(monkeypatch, "managed")
    assert role("Minio")["secret_access_key"] == SECRET and not key_file().exists()


@pytest.mark.parametrize("key", [None, KEY_1])
def test_an_unprotected_configuration_needs_no_key(monkeypatch, key):
    if key is not None:
        monkeypatch.setenv("ASM_CONFIG_KEY", key)
    write(TEAM)
    start(monkeypatch)
    start(monkeypatch)
    assert role("Team") and not key_file().exists()


@pytest.mark.parametrize("stored", [False, True], ids=["first-start", "stored"])
@pytest.mark.parametrize("source", ["value", "file"])
def test_a_selected_key_that_is_broken_stops_the_start(monkeypatch, tmp_path, stored, source):
    if stored:
        write(TEAM)
        start(monkeypatch)
    write(KEYED)
    if source == "value":
        monkeypatch.setenv("ASM_CONFIG_KEY", "not a key")
    else:
        monkeypatch.setenv("ASM_CONFIG_KEY_FILE", str(tmp_path / "absent"))
    assert "key" in refusal(monkeypatch)
    assert untouched() if not stored else generation() == 1


@pytest.mark.parametrize(
    ("key", "state", "usable"),
    [(KEY_1, "available", {"Vault", "Keys", "Plain"}), (KEY_2, "mismatch", {"Plain"}), (None, "missing", {"Plain"})],
)
def test_a_lost_key_costs_only_the_protected_roles(monkeypatch, key, state, usable):
    monkeypatch.setenv("ASM_SSE_KEY_VAULT", CUSTOMER_KEY)
    if key is not None:
        monkeypatch.setenv("ASM_CONFIG_KEY", key)
    write_rows(json.dumps(PINNED), control=control_record.ControlRecord("database", UPGRADED).dump())
    stored = rows()
    config.CONFIG_FILE.unlink()
    start(monkeypatch)
    loaded = config.load_config()
    assert loaded.stored.key_state == state
    assert {role["name"] for role in loaded["roles"]} - loaded.unavailable_roles.keys() == usable
    # Nobody can check the signed exception without the key, so the strict default applies.
    assert config.storage_endpoint_policy().strict is (key != KEY_1)
    assert rows() == stored and not key_file().exists()


@pytest.mark.parametrize(("value", "usable"), [(CUSTOMER_KEY, True), (CUSTOMER_KEY[1:], False), (None, False)])
def test_a_customer_key_that_can_not_be_used_costs_only_its_role(monkeypatch, value, usable):
    if value is not None:
        monkeypatch.setenv("ASM_SSE_KEY_VAULT", value)
    monkeypatch.setenv("ASM_CONFIG_KEY", KEY_1)
    write_rows(json.dumps(PINNED))
    start(monkeypatch)
    loaded = config.load_config()
    assert list(loaded.unavailable_roles) == ([] if usable else ["Vault"])
    assert {"Keys", "Plain"} <= {role["name"] for role in loaded["roles"]}


# --- What an import keeps ---


def test_the_first_adoption_keeps_every_grant(monkeypatch):
    users.create_user("member", "hash", allowed_roles=["Team", "Gone"], must_change_password=False)
    users.update_user("member", default_role="Team")
    write(TEAM)
    start(monkeypatch)
    member = users.get_user_by_username("member")
    assert (member["allowed_roles"], member["default_role"]) == (["Gone", "Team"], "Team")


@pytest.mark.parametrize(
    ("value", "origin", "approved"),
    [(CUSTOMER_KEY, UPGRADED, True), (CUSTOMER_KEY, FRESH, True), (None, UPGRADED, False)],
)
def test_only_a_working_customer_key_connection_is_approved(monkeypatch, caplog, value, origin, approved):
    installed(origin)
    if value is not None:
        monkeypatch.setenv("ASM_SSE_KEY_VAULT", value)
    write(VAULT)
    with caplog.at_level(logging.WARNING):
        start(monkeypatch)
    assert config.load_config().stored.approved_roles == ({"Vault"} if approved else set())
    assert "https://store.example.com" in caplog.text and CUSTOMER_KEY not in caplog.text
    if not approved:
        # Installing the variable later approves nothing.
        monkeypatch.setenv("ASM_SSE_KEY_VAULT", CUSTOMER_KEY)
        start(monkeypatch)
        assert config.load_config().unavailable_roles["Vault"][0] == "ROLE_OPERATOR_APPROVAL_REQUIRED"


@pytest.mark.parametrize("value", ["none", "https://store.example.com"])
def test_an_explicit_list_wins_over_the_kept_private_access(monkeypatch, value):
    installed(UPGRADED)
    write(PRIVATE)
    start(monkeypatch)
    assert not config.storage_endpoint_policy().strict
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", value)
    assert config.storage_endpoint_policy().strict


# --- Interruptions ---


class Killed(BaseException):
    """The process is gone: no handler of ASM runs for this one."""


@contextmanager
def killed_at(statement):
    def die(_connection, _cursor, text, *_rest):
        if text.startswith(statement):
            raise Killed

    engine = database.get_engine()
    event.listen(engine, "before_cursor_execute", die)
    try:
        yield
    finally:
        event.remove(engine, "before_cursor_execute", die)


@contextmanager
def killed_before_commit():
    written = []

    def note(_connection, _cursor, text, *_rest):
        if text.startswith("INSERT INTO app_config"):
            written.append(text)

    def die(connection):
        if written:
            connection.invalidate()  # a dead process takes its connection with it
            raise Killed

    engine = database.get_engine()
    event.listen(engine, "before_cursor_execute", note)
    event.listen(engine, "commit", die)
    try:
        yield
    finally:
        event.remove(engine, "commit", die)
        event.remove(engine, "before_cursor_execute", note)


@pytest.mark.parametrize(
    "moment",
    [lambda: killed_at("INSERT INTO app_config"), lambda: killed_at("UPDATE app_config"), killed_before_commit],
    ids=["document", "control", "commit"],
)
def test_an_interrupted_import_starts_over_with_the_same_key(monkeypatch, moment):
    installed(UPGRADED)
    content = write(PRIVATE)
    with moment(), pytest.raises(Killed):
        start(monkeypatch)
    assert untouched(UPGRADED)
    assert config.CONFIG_FILE.read_bytes() == content
    key = key_file().read_bytes()
    start(monkeypatch)
    assert key_file().read_bytes() == key
    assert role("Minio")["secret_access_key"] == SECRET and not config.storage_endpoint_policy().strict


def test_a_failed_import_is_a_refusal_without_database_details(monkeypatch, caplog):
    write(KEYED)

    def fail(_connection, _cursor, text, *_rest):
        if text.startswith("INSERT INTO app_config"):
            raise OperationalError(text, {"document": SECRET}, Exception(SECRET))

    engine = database.get_engine()
    event.listen(engine, "before_cursor_execute", fail)
    try:
        assert "Nothing was imported" in refusal(monkeypatch)
    finally:
        event.remove(engine, "before_cursor_execute", fail)
    assert untouched() and SECRET not in caplog.text


def test_a_key_that_can_not_be_created_imports_nothing(monkeypatch):
    from another_s3_manager.configuration import protection

    write(KEYED)

    def full(_source):
        raise protection.KeySourceError("the configuration key can't be created")

    monkeypatch.setattr(protection, "create_default_key", full)
    assert "Nothing was imported" in refusal(monkeypatch)
    assert untouched() and config.CONFIG_FILE.exists()


def test_the_start_that_imports_warns_once_about_the_plaintext_backup(monkeypatch, caplog):
    write(KEYED)
    backup = config.CONFIG_FILE.with_name("config.json.migrated.bak").absolute()
    with caplog.at_level(logging.INFO):
        start(monkeypatch)
    warned = [record for record in caplog.records if "plaintext credentials" in record.getMessage()]
    assert [record.levelno for record in warned] == [logging.WARNING]
    assert warned[0].getMessage().endswith(f"File: {backup}")
    assert f"Importing the configuration from {config.CONFIG_FILE}." in caplog.messages
    assert SECRET not in caplog.text
    caplog.clear()
    with caplog.at_level(logging.INFO):
        start(monkeypatch)
    assert "plaintext" not in caplog.text and "Importing" not in caplog.text


def test_a_backup_without_credentials_is_not_called_plaintext(monkeypatch, caplog):
    write(TEAM)
    with caplog.at_level(logging.INFO):
        start(monkeypatch)
    assert backups() == ["config.json.migrated.bak"] and "plaintext" not in caplog.text


def test_a_start_between_the_commit_and_the_rename_finishes_the_rename(monkeypatch):
    content = write(TEAM)
    start(monkeypatch, retire=False)
    assert control().source["retirement"] == "pending" and config.CONFIG_FILE.exists()
    stored = rows()
    start(monkeypatch)
    assert control().source["retirement"] == "retired" and rows()[1:] == stored[1:]
    assert config.CONFIG_FILE.with_name("config.json.migrated.bak").read_bytes() == content


def test_a_rename_that_was_not_recorded_is_recognized(monkeypatch):
    write(TEAM)
    start(monkeypatch, retire=False)
    config.CONFIG_FILE.rename(config.CONFIG_FILE.with_name("config.json.migrated.bak"))
    stored = rows()
    start(monkeypatch)
    assert control().source["retirement"] == "retired"
    assert rows()[1:] == stored[1:] and backups() == ["config.json.migrated.bak"]


def test_a_replaced_file_is_not_renamed_as_the_imported_one(monkeypatch):
    write(TEAM)
    start(monkeypatch, retire=False)
    replacement = write(KEYED)
    start(monkeypatch)
    assert config.CONFIG_FILE.read_bytes() == replacement and backups() == []
    assert role("Team")
    assert config.source_warnings() == ["SOURCE_IGNORED", "PLAINTEXT_BACKUP"]


def test_a_file_that_can_not_be_renamed_is_reported_and_tried_again(monkeypatch, caplog):
    content = write(KEYED)

    def refuse(*_args):
        raise OSError(16, "Device or resource busy")

    start(monkeypatch, retire=False)
    with monkeypatch.context() as patch:
        patch.setattr(source_file.os, "replace", refuse)
        config.retire_imported_source()
    assert control().source["retirement"] == "retained"
    assert config.CONFIG_FILE.read_bytes() == content and backups() == []
    assert "It is no longer the configuration authority" in caplog.text
    assert config.source_warnings() == ["SOURCE_IGNORED", "PLAINTEXT_BACKUP"]
    assert role("Keyed")
    start(monkeypatch)
    assert control().source["retirement"] == "retired" and not config.CONFIG_FILE.exists()


def test_a_placeholder_that_can_not_be_removed_does_not_stop_the_start(monkeypatch, caplog):
    write(TEAM)

    def refuse(*_args, **_kwargs):
        raise OSError(16, "Device or resource busy")

    start(monkeypatch, retire=False)
    with monkeypatch.context() as patch:
        patch.setattr(source_file.os, "replace", refuse)
        patch.setattr(source_file.Path, "unlink", refuse)
        config.retire_imported_source()
    assert control().source["retirement"] == "retained" and config.CONFIG_FILE.exists()
    assert "could not be removed" in caplog.text


@contextmanager
def replaced_before_the_rename(monkeypatch, *, occupied=False):
    """Somebody puts another file there after ASM compared it, and with `occupied` one more after the move."""
    rename = os.replace

    def race(path, backup):
        put(path, KEYED)
        rename(path, backup)
        if occupied:
            put(path, {**TEAM, "name": "Newest"})

    with monkeypatch.context() as patch:
        patch.setattr(source_file.os, "replace", race)
        yield


def test_a_replacement_that_was_moved_by_mistake_goes_back(monkeypatch, caplog):
    write(TEAM)
    start(monkeypatch, retire=False)
    with replaced_before_the_rename(monkeypatch):
        config.retire_imported_source()
    assert json.loads(config.CONFIG_FILE.read_bytes())["roles"] == [KEYED] and backups() == []
    assert "was replaced while it was being retired. The replacement was left in place" in caplog.text
    start(monkeypatch)
    assert config.CONFIG_FILE.exists() and role("Team") and control().source["retirement"] == "retired"


def test_a_moved_replacement_never_overwrites_a_newer_file(monkeypatch, caplog):
    write(TEAM)
    start(monkeypatch, retire=False)
    with replaced_before_the_rename(monkeypatch, occupied=True):
        config.retire_imported_source()
    assert json.loads(config.CONFIG_FILE.read_bytes())["roles"][0]["name"] == "Newest"
    (moved,) = backups()
    backup = config.CONFIG_FILE.with_name(moved)
    assert json.loads(backup.read_bytes())["roles"] == [KEYED]
    assert f"The replacement is now {backup} and could not be moved back" in caplog.text


def test_no_older_backup_is_replaced(monkeypatch):
    older = config.CONFIG_FILE.with_name("config.json.migrated.bak")
    older.write_text("older")
    content = write(TEAM)
    start(monkeypatch)
    assert older.read_text() == "older"
    assert config.CONFIG_FILE.with_name("config.json.migrated.bak.2").read_bytes() == content


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX permissions")
def test_the_backup_is_private_from_its_first_moment(monkeypatch):
    write(KEYED)
    config.CONFIG_FILE.chmod(0o644)
    start(monkeypatch, retire=False)
    moved, rename = [], os.replace

    def record(path, backup):
        moved.append(stat.S_IMODE(path.stat().st_mode))
        rename(path, backup)

    with monkeypatch.context() as patch:
        patch.setattr(source_file.os, "replace", record)
        config.retire_imported_source()
    assert moved == [0o600]
    backup = config.CONFIG_FILE.with_name("config.json.migrated.bak")
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert config.source_warnings() == ["PLAINTEXT_BACKUP"]
    backup.unlink()
    assert config.source_warnings() == []


def test_permissions_that_can_not_be_restricted_do_not_keep_the_file(monkeypatch, caplog):
    write(KEYED)
    start(monkeypatch, retire=False)

    def refuse(*_args, **_kwargs):
        raise PermissionError(1, "Operation not permitted")

    with monkeypatch.context() as patch:
        patch.setattr(source_file.Path, "chmod", refuse)
        config.retire_imported_source()
    assert control().source["retirement"] == "retired" and not config.CONFIG_FILE.exists()
    assert "could not be restricted" in caplog.text


def test_a_process_that_was_slower_follows_the_recorded_authority(monkeypatch):
    """Two servers started at once: the second one finds generation 1 and imports nothing."""
    write(TEAM)
    original = configuration.DatabaseConfiguration.initialize

    def overtaken(self, *args):
        monkeypatch.setattr(configuration.DatabaseConfiguration, "initialize", original)
        write_rows(document.StoredDocument({"roles": [{"name": "Other", "type": "default"}]}))
        return original(self, *args)

    monkeypatch.setattr(configuration.DatabaseConfiguration, "initialize", overtaken)
    start(monkeypatch)
    assert generation() == 1 and role("Other")
