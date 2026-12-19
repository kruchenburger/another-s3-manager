"""Whole server starts: schema, configuration authority, accounts and the order between them (ASM-14)."""

import json
import logging
import os

import pytest
from sqlalchemy import inspect

from another_s3_manager import cli, config, configuration, constants, control_record, database, schema, users
from another_s3_manager.configuration import protection, source_file
from tests.test_schema_upgrade import BEFORE_CONFIG, HEAD, PREVIOUS, control_of, empty_database, previous_release_schema

assert empty_database  # the fixture, used by name

SECRET = "example-only-secret"
TEAM = {"name": "Team", "type": "default"}
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16, "secret_access_key": SECRET}
UNSAFE = {
    **KEYED,
    "type": "s3_compatible",
    "endpoint_url": "http://store.example.com",
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_KEYED",
}
WAY_BACK = (
    "\nThe database schema is already upgraded, so ASM 1.8 does not start on it. To go back to 1.8, stop ASM and run: "
    "asm db downgrade --to c180a001 --yes"
)


def export_way_back():
    return (
        "\nThe database schema is already upgraded, so ASM 1.8 does not start on it. To go back to 1.8, stop ASM, "
        "choose a new FILE and run:\n"
        "asm config prepare-rollback --to 1.8 --output FILE --yes\n"
        "asm db downgrade --to c180a001 --config-file FILE --yes\n"
        "If the first command refuses, fix its reason first. Then start ASM 1.8 with these settings, and with "
        "ASM_ALLOWED_STORAGE_ORIGINS if the first command names it:\n"
        "S3_FILE_MANAGER_CONFIG=FILE\n"
        f"DATA_DIR={os.path.abspath(constants.get_data_dir())}"
    )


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


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        ({"roles": [{**KEYED, "allowed_buckets": "all"}]}, "allowed_buckets"),
        ({"roles": [KEYED], "move_max_objects": 0}, "move_max_objects has a value that ASM 1.8 could not use"),
    ],
    ids=["role", "setting"],
)
def test_a_file_that_can_not_be_imported_stops_before_the_schema_changes(engine, caplog, settings, reason):
    """ASM 1.8 still starts on this data."""
    previous_release_schema(engine, BEFORE_CONFIG)
    config.CONFIG_FILE.write_text(json.dumps(settings), encoding="utf-8")
    before = config.CONFIG_FILE.read_bytes()
    message = refused(caplog)
    assert "cannot be imported" in message and reason in message
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()
    assert config.CONFIG_FILE.read_bytes() == before and not has_key()


def test_a_managed_start_without_its_file_stops_before_the_schema_changes(engine, caplog, monkeypatch):
    previous_release_schema(engine, BEFORE_CONFIG)
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    config.CONFIG_FILE.unlink()
    assert "requires a readable configuration file" in refused(caplog)
    assert revision(engine) == BEFORE_CONFIG


def broken_key(monkeypatch):
    monkeypatch.setenv("ASM_CONFIG_KEY", "not a key")
    write(KEYED)


def no_new_key(monkeypatch):
    def full(_source):
        raise protection.KeySourceError("the configuration key can't be created")

    monkeypatch.setattr(protection, "create_default_key", full)
    write(TEAM)  # the upgrade itself needs a key: it signs the kept private access


def unsafe_managed_role(monkeypatch):
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    write(UNSAFE)


def unstorable_managed_name(monkeypatch):
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    write({**TEAM, "name": "x" * 300})


@pytest.mark.parametrize(
    ("prepare", "reason"),
    [
        (broken_key, "key"),
        (no_new_key, "can't be created. Nothing was imported."),
        (unsafe_managed_role, "config.json: role 'Keyed': endpoint: SSE-C"),
        (unstorable_managed_name, "config.json: Role name"),
    ],
)
def test_what_can_be_checked_stops_before_the_schema_changes(engine, caplog, monkeypatch, prepare, reason):
    if prepare is unstorable_managed_name and engine.dialect.name == "sqlite":
        pytest.skip("SQLite stores every name")
    previous_release_schema(engine, BEFORE_CONFIG)
    prepare(monkeypatch)
    before = config.CONFIG_FILE.read_bytes()
    message = refused(caplog)
    assert reason in message and "asm db downgrade" not in message
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()
    assert config.CONFIG_FILE.read_bytes() == before and not has_key()


def failing_activation(monkeypatch):
    def fail(_clear_clients):
        raise configuration.OperatorRefusal("CONFIG_UNAVAILABLE", "The database is gone.")

    monkeypatch.setattr(config, "activate", fail)


@pytest.mark.parametrize("upgrade", [BEFORE_CONFIG, PREVIOUS, None])
def test_a_failure_after_the_migration_names_the_way_back(engine, caplog, monkeypatch, upgrade):
    if upgrade:
        previous_release_schema(engine, upgrade)
    write(TEAM)
    failing_activation(monkeypatch)
    assert refused(caplog) == "The database is gone." + (WAY_BACK if upgrade else "")
    assert revision(engine) == HEAD


def test_the_named_way_back_works(engine, caplog, monkeypatch, capsys):
    previous_release_schema(engine, BEFORE_CONFIG)
    write(TEAM)
    failing_activation(monkeypatch)
    command = refused(caplog).rpartition("run: asm ")[2].split()
    assert cli.main(command) == 0, capsys.readouterr().err
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()


def failing_accounts(monkeypatch):
    from another_s3_manager import migration

    def fail():
        raise RuntimeError

    monkeypatch.setattr(migration, "migrate_json_if_needed", fail)


@pytest.mark.parametrize("mode", ["database", "managed"])
def test_the_way_back_after_the_configuration_is_adopted_works(engine, caplog, monkeypatch, capsys, tmp_path, mode):
    monkeypatch.setenv("ASM_CONFIG_MODE", mode)
    previous_release_schema(engine, BEFORE_CONFIG)
    write(TEAM)
    failing_accounts(monkeypatch)
    message = refused(caplog)
    assert message.startswith("Importing users.json and bans.json failed") and message.endswith(export_way_back())
    assert control_of(engine).mode == mode
    output = tmp_path / "back.json"
    commands = [line for line in message.splitlines() if line.startswith("asm ")]
    assert len(commands) == 2
    for command in commands:
        arguments = [str(output) if word == "FILE" else word for word in command.split()[1:]]
        assert cli.main(arguments) == 0, capsys.readouterr().err
    assert json.loads(output.read_text(encoding="utf-8"))["roles"][0]["name"] == "Team"
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()


def test_only_an_unfinished_first_start_names_the_way_back(engine, caplog, monkeypatch):
    previous_release_schema(engine, BEFORE_CONFIG)
    write(TEAM)
    with monkeypatch.context() as patch:
        failing_accounts(patch)
        assert refused(caplog).endswith(export_way_back())
        # The imported file still waits, so the next start is part of the first one.
        assert control_of(engine).source["retirement"] == "pending"
        assert refused(caplog).endswith(export_way_back())
    start()
    failing_activation(monkeypatch)
    assert refused(caplog) == "The database is gone."


@pytest.mark.sqlite_only
def test_waiting_accounts_keep_the_first_start_unfinished(engine, caplog, monkeypatch):
    """A managed file is never retired, so only the accounts show it."""
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")
    account = {"username": "old", "password_hash": "h", "is_admin": False, "allowed_roles": ["Team"], "theme": "auto"}
    (constants.get_data_dir() / "users.json").write_text(json.dumps({"users": [account]}))
    write(TEAM)
    with monkeypatch.context() as patch:
        failing_accounts(patch)
        assert refused(caplog).endswith(export_way_back())
    with monkeypatch.context() as patch:
        failing_activation(patch)
        assert refused(caplog) == "The database is gone." + export_way_back()
    start()
    assert users.get_user_by_username("old") is not None
    failing_activation(monkeypatch)
    assert refused(caplog) == "The database is gone."


def test_the_schema_never_changes_without_the_check(engine, caplog, monkeypatch):
    """The database can't be inspected while the configuration is invalid too."""

    def busy(*_args):
        raise schema.DatabaseStartupError("busy")

    previous_release_schema(engine, BEFORE_CONFIG)
    unsafe_managed_role(monkeypatch)
    with monkeypatch.context() as patch:
        patch.setattr(schema, "_classify", busy)
        assert refused(caplog) == "busy"
    assert revision(engine) == BEFORE_CONFIG and "app_config" not in inspect(engine).get_table_names()


@pytest.mark.parametrize("content", [None, "{broken"], ids=["missing", "invalid"])
def test_the_log_names_a_managed_file_that_can_not_be_used(engine, caplog, monkeypatch, content):
    """At the start and while ASM runs. The answer of the web and of MCP does not name it."""
    monkeypatch.setenv("ASM_CONFIG_MODE", "managed")

    def damage():
        config.CONFIG_FILE.unlink() if content is None else config.CONFIG_FILE.write_text(content)

    write(TEAM)
    start()
    config.load_config()
    damage()
    with pytest.raises(configuration.ConfigInvalid) as error:
        config.load_config()
    assert str(config.CONFIG_FILE) not in error.value.public_message()
    # Alembic's fileConfig may have disabled the logger; the start below enables the handler again.
    caplog.clear()
    logging.getLogger("another_s3_manager").disabled = False
    start()
    assert f"The configuration file {config.CONFIG_FILE} can't be used" in caplog.text


def test_an_explicit_migration_keeps_the_evidence_for_a_later_import(engine, caplog, capsys):
    """`asm db migrate` runs first; the import fails, is repaired and still counts as an upgrade."""
    previous_release_schema(engine, BEFORE_CONFIG)
    assert cli.main(["db", "migrate"]) == 0
    assert control_of(engine) == control_record.new(control_record.LEGACY_DATABASE)
    config.CONFIG_FILE.write_text("{broken", encoding="utf-8")
    message = refused(caplog)
    assert "cannot be imported" in message and message.endswith(WAY_BACK)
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
        assert refused(caplog).endswith(export_way_back())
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
def test_a_restart_never_starts_an_empty_asm_in_another_directory(monkeypatch, tmp_path, caplog):
    """The configuration file is retired, so only the database shows where the installation is."""
    from another_s3_manager import main

    home, image = tmp_path / "home", tmp_path / "image"
    home.mkdir()
    for name in ("DATA_DIR", "DATABASE_URL", "ASM_CONFIG_MODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("S3_FILE_MANAGER_CONFIG", str(home / "config.json"))
    for module in (constants, config):
        monkeypatch.setattr(module, "CONFIG_FILE", home / "config.json")
    monkeypatch.setattr(constants, "IMAGE_DATA_DIR", image)
    monkeypatch.setattr(constants, "_resolved_data_dir", None)
    monkeypatch.setattr(main, "LocationError", constants.LocationError)  # other tests reload `constants`
    monkeypatch.setattr(main.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(main.logger, "propagate", False)
    database.reset_engine_for_tests()
    write(TEAM)
    start()
    assert (home / "another_s3_manager.db").exists() and not config.CONFIG_FILE.exists()

    database.reset_engine_for_tests()
    monkeypatch.setattr(constants, "_resolved_data_dir", None)
    can_use = constants._can_use_dir
    monkeypatch.setattr(constants, "_can_use_dir", lambda path: path != home and can_use(path))
    message = refused(caplog)
    assert f"The data directory {home} holds an ASM installation (another_s3_manager.db)" in message
    assert "Restore write access to that directory, or set DATA_DIR" in message
    assert not image.exists()


@pytest.mark.sqlite_only
def test_a_source_that_changes_while_it_is_read_is_refused(monkeypatch):
    """Three racing replacements in a row: nothing is imported from a mixture."""
    identities = iter(range(100))
    monkeypatch.setattr(source_file, "file_identity", lambda _status: next(identities))
    with pytest.raises(source_file.document.OperatorRefusal, match="changed while it was being read"):
        source_file.read_operator_file(config.CONFIG_FILE)
