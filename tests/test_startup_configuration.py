"""Whole server starts: schema, configuration authority, accounts and the order between them (ASM-14)."""

import json
import logging

import pytest
from sqlalchemy import inspect

from another_s3_manager import cli, config, constants, control_record, users
from another_s3_manager.configuration import source_file
from tests.test_schema_upgrade import BEFORE_CONFIG, HEAD, control_of, empty_database, previous_release_schema

assert empty_database  # the fixture, used by name

SECRET = "example-only-secret"
TEAM = {"name": "Team", "type": "default"}
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16, "secret_access_key": SECRET}


@pytest.fixture
def engine(empty_database, monkeypatch, caplog, app_client):
    from another_s3_manager import main

    monkeypatch.delenv("ASM_CONFIG_MODE")
    monkeypatch.setattr(main.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(main.logger, "propagate", False)
    return empty_database


def write(*roles, **settings):
    config.CONFIG_FILE.write_text(json.dumps({"roles": list(roles), **settings}), encoding="utf-8")


def start():
    from another_s3_manager import main

    config._database_configuration = None
    config._managed = None
    main.run_startup_tasks()


def refused(caplog):
    caplog.clear()
    logging.getLogger("another_s3_manager").disabled = False  # alembic's fileConfig in an earlier start
    with pytest.raises(SystemExit) as caught:
        start()
    assert caught.value.code == 1
    critical = [record.getMessage() for record in caplog.records if record.levelno == logging.CRITICAL]
    assert len(critical) == 1 and SECRET not in caplog.text
    return critical[0]


def revision(engine):
    with engine.connect() as connection:
        return connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()


def has_key():
    return (constants.get_data_dir() / "config.key").exists()


def test_a_new_installation_is_strict(engine):
    config.CONFIG_FILE.unlink()
    start()
    assert control_of(engine) == control_record.ControlRecord("database", control_record.FRESH)
    assert config.storage_endpoint_policy().strict and not has_key()
    assert config.load_config().authority == ("database", 1)
    assert not config.CONFIG_FILE.exists()


def test_an_upgrade_imports_the_file_and_keeps_access(engine):
    previous_release_schema(engine, BEFORE_CONFIG)
    with engine.begin() as connection:  # the only account of this schema
        connection.exec_driver_sql("INSERT INTO user_roles (user_id, role_name) VALUES (1, 'Team')")
    write(TEAM, KEYED, default_role="Team")
    start()
    recorded = control_of(engine)
    assert (recorded.mode, recorded.origin) == ("database", control_record.LEGACY_DATABASE)
    assert not config.storage_endpoint_policy().strict and has_key()
    member = users.get_user_by_username("kept")
    # The instance-wide default of 1.x becomes the member's own, from the adopted configuration.
    assert (member["allowed_roles"], member["default_role"]) == (["Team"], "Team")
    assert not config.CONFIG_FILE.exists() and recorded.source["retirement"] == "retired"
    start()
    assert control_of(engine) == recorded


def test_a_file_that_can_not_be_imported_stops_before_the_schema_changes(engine, caplog):
    """ASM 1.8 still starts on this data."""
    previous_release_schema(engine, BEFORE_CONFIG)
    config.CONFIG_FILE.write_text(json.dumps({"roles": [{**KEYED, "allowed_buckets": "all"}]}), encoding="utf-8")
    before = config.CONFIG_FILE.read_bytes()
    assert "cannot be imported" in refused(caplog)
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()
    assert config.CONFIG_FILE.read_bytes() == before and not has_key()


def test_a_managed_start_without_its_file_stops_before_the_schema_changes(engine, caplog, monkeypatch):
    previous_release_schema(engine, BEFORE_CONFIG)
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    config.CONFIG_FILE.unlink()
    assert "requires a readable configuration file" in refused(caplog)
    assert revision(engine) == BEFORE_CONFIG


def test_an_explicit_migration_keeps_the_evidence_for_a_later_import(engine, caplog, capsys):
    """`asm db migrate` runs first; the import fails, is repaired and still counts as an upgrade."""
    previous_release_schema(engine, BEFORE_CONFIG)
    assert cli.main(["db", "migrate"]) == 0
    assert control_of(engine) == control_record.new(control_record.LEGACY_DATABASE)
    config.CONFIG_FILE.write_text("{broken", encoding="utf-8")
    assert "cannot be imported" in refused(caplog)
    assert control_of(engine) == control_record.new(control_record.LEGACY_DATABASE)
    write(TEAM)
    start()
    assert control_of(engine).origin == control_record.LEGACY_DATABASE
    assert not config.storage_endpoint_policy().strict


def test_an_interrupted_first_start_stays_a_new_installation(engine, monkeypatch):
    class Killed(BaseException):
        pass

    def die(*_args):
        raise Killed

    write(TEAM)
    with monkeypatch.context() as patch:
        patch.setattr(config, "activate", die)
        with pytest.raises(Killed):
            start()
    assert revision(engine) == HEAD and control_of(engine) == control_record.new(control_record.FRESH)
    start()
    assert control_of(engine).origin == control_record.FRESH and config.storage_endpoint_policy().strict


def test_a_stored_configuration_never_falls_back_to_the_file(engine, caplog):
    write(TEAM)
    start()
    with engine.begin() as connection:
        connection.exec_driver_sql("DELETE FROM app_config WHERE id = 1")
    write(KEYED)
    before = config.CONFIG_FILE.read_bytes()
    refused(caplog)
    assert config.CONFIG_FILE.read_bytes() == before


@pytest.mark.parametrize("name", ["users.json", "bans.json"])
def test_the_file_waits_until_every_account_is_adopted(engine, caplog, monkeypatch, name):
    """Only SQLite has JSON accounts. The configuration commits first; a restart finishes the accounts."""
    if engine.dialect.name != "sqlite":
        pytest.skip("server engines never import users.json")
    from another_s3_manager import migration

    account = {"username": "old", "password_hash": "h", "is_admin": False, "allowed_roles": ["Team"], "theme": "auto"}
    (constants.get_data_dir() / "users.json").write_text(json.dumps({"users": [account]}))
    (constants.get_data_dir() / "bans.json").write_text("{}")
    write(TEAM)

    def fail():
        raise RuntimeError(name)

    with monkeypatch.context() as patch:
        patch.setattr(migration, "migrate_json_if_needed", fail)
        refused(caplog)
    recorded = control_of(engine)
    assert (recorded.mode, recorded.origin) == ("database", control_record.LEGACY_SQLITE_FILES)
    assert recorded.source["retirement"] == "pending" and config.CONFIG_FILE.exists()
    start()
    assert users.get_user_by_username("old")["allowed_roles"] == ["Team"]
    assert control_of(engine).source["retirement"] == "retired" and not config.CONFIG_FILE.exists()


@pytest.mark.sqlite_only
def test_another_data_dir_in_the_file_stops_before_anything_is_created(monkeypatch, tmp_path, caplog):
    from another_s3_manager import main

    monkeypatch.delenv("DATA_DIR")
    named = tmp_path / "elsewhere"
    write(TEAM, data_dir=str(named))
    monkeypatch.setattr(constants, "_resolved_data_dir", None)
    monkeypatch.setattr(main, "LocationError", constants.LocationError)  # other tests reload `constants`
    before = sorted(tmp_path.rglob("*"))
    with pytest.raises(SystemExit):
        start()
    assert f"DATA_DIR={named}" in caplog.text
    assert sorted(tmp_path.rglob("*")) == before


@pytest.mark.sqlite_only
def test_a_source_that_changes_while_it_is_read_is_refused(monkeypatch):
    """Three racing replacements in a row: nothing is imported from a mixture."""
    identities = iter(range(100))
    monkeypatch.setattr(source_file, "file_identity", lambda _status: next(identities))
    with pytest.raises(source_file.document.OperatorRefusal, match="changed while it was being read"):
        source_file.read_operator_file(config.CONFIG_FILE)
