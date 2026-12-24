"""Upgrade a previous release's schema and downgrade back to it, on every engine."""

import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from threading import Event, Thread, current_thread

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import event, inspect, select, text
from sqlalchemy.exc import DBAPIError

from another_s3_manager import cli, config, configuration, constants, control_record, database, schema
from another_s3_manager.models import AppConfig, Base

PREVIOUS = "c131a001"
# The last revision without app_config: 1.8.x.
BEFORE_CONFIG = "c180a001"
HEAD = "c200a001"
BEHIND = "The database schema is not up to date and ASM_DB_MIGRATE_ON_START is false. Stop ASM and run: asm db migrate"


@pytest.fixture
def empty_database(request, monkeypatch, tmp_path):
    if database.get_engine().dialect.name != "sqlite":
        return request.getfixturevalue("disposable_database")
    database.reset_engine_for_tests()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'empty.db'}")
    return database.get_engine()


def run(capsys, *args, code=0):
    capsys.readouterr()
    assert cli.main(["db", *args]) == code
    captured = capsys.readouterr()
    if code:
        assert not captured.out
        return captured.err.rstrip()
    assert not captured.err
    return captured.out.rstrip()


def previous_release_schema(engine, revision=PREVIOUS):
    """What an older release leaves behind (1.7.x by default): its tables, its stamp and one account."""
    names = schema._tables_at(revision)
    with engine.begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name in names])
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)")
        conn.exec_driver_sql(f"INSERT INTO alembic_version VALUES ('{revision}')")
        conn.execute(
            text(
                "INSERT INTO users (id, username, password_hash, is_admin, theme, must_change_password, "
                "password_set_via, auth_source, is_disabled, session_epoch, created_at, updated_at) "
                "VALUES (1, 'kept', 'hash', FALSE, 'auto', FALSE, 'ui', 'local', FALSE, 0, "
                "'2030-01-01 00:00:00', '2030-01-01 00:00:00')"
            )
        )


def insert_grant(engine):
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO oauth_grants (user_id, auth_generation, session_epoch, amr, client_id, client_kind, "
                "client_name, redirect_host, scope, resource, refresh_hash, refresh_successor_used, created_at, "
                "expires_at) VALUES (1, 'gen', 0, 'pwd', 'adm_cursor', 'configured', 'Cursor', 'loopback', "
                "'mcp:read', 'https://asm.example/mcp', :hash, FALSE, '2030-01-01 00:00:00', '2030-01-08 00:00:00')"
            ),
            {"hash": "c" * 64},
        )


def count(engine, table):
    with engine.connect() as conn:
        return conn.exec_driver_sql(f"SELECT COUNT(*) FROM {table}").scalar_one()


def test_upgrade_from_previous_release(empty_database, monkeypatch, capsys, caplog):
    engine = empty_database
    previous_release_schema(engine)
    # The old revision is known: never the "a newer ASM created it" refusal.
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    with pytest.raises(schema.DatabaseStartupError) as error:
        schema.ensure_schema()
    assert str(error.value) == BEHIND
    assert run(capsys, "status").splitlines()[1] == f"schema:    {PREVIOUS} (behind: run asm db migrate)"
    assert "oauth_grants" not in inspect(engine).get_table_names()

    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "true")
    with caplog.at_level(logging.INFO, logger=schema.logger.name):
        assert schema.ensure_schema() == PREVIOUS
    assert f"Upgrading the database schema from {PREVIOUS} to {HEAD}." in caplog.messages
    if engine.name != "sqlite":
        assert "Verifying the database schema." in caplog.messages
        assert f"Schema upgraded from {PREVIOUS} to {HEAD}." in caplog.messages
    lines = run(capsys, "status").splitlines()
    assert lines[1] == f"schema:    {HEAD} (up to date)"
    assert lines[2].startswith("rows:      users 1, ") and lines[2].endswith(", oauth_grants 0")
    insert_grant(engine)
    assert count(engine, "oauth_grants") == 1
    assert run(capsys, "migrate") == f"Schema is up to date ({HEAD})."


def test_explicit_migrate_upgrades_previous_release(empty_database, monkeypatch, capsys):
    previous_release_schema(empty_database)
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    assert run(capsys, "migrate") == f"Schema upgraded from {PREVIOUS} to {HEAD}."
    schema.ensure_schema()


def test_downgrade_round_trip(empty_database, capsys):
    engine = empty_database
    previous_release_schema(engine)
    assert run(capsys, "migrate") == f"Schema upgraded from {PREVIOUS} to {HEAD}."
    insert_grant(engine)
    assert run(capsys, "downgrade", "--to", PREVIOUS, "--yes") == (
        f"Schema downgraded from {HEAD} to {PREVIOUS}.\nDropped: app_config, oauth_grants."
    )
    assert "oauth_grants" not in inspect(engine).get_table_names()
    assert count(engine, "users") == 1
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").all() == [(PREVIOUS,)]
    assert run(capsys, "downgrade", "--to", PREVIOUS, "--yes") == f"Schema is already at {PREVIOUS}."
    # upgrade -> downgrade -> upgrade
    assert schema.ensure_schema() == PREVIOUS
    assert count(engine, "oauth_grants") == 0
    assert count(engine, "users") == 1


def test_downgrade_refuses_a_fresh_database(empty_database, capsys):
    assert run(capsys, "downgrade", "--to", PREVIOUS, "--yes", code=1) == (
        "The database is not initialised; there is nothing to downgrade."
    )


@pytest.mark.sqlite_only
def test_downgrade_usage(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    assert schema.downgrade_targets() == (BEFORE_CONFIG, PREVIOUS)
    for args in ([], ["--to", HEAD, "--yes"], ["--to", "35173f08b83b", "--yes"], ["--to", PREVIOUS]):
        with pytest.raises(SystemExit) as exc:
            cli.main(["db", "downgrade", *args])
        assert exc.value.code == 2
    assert "confirmation requires a TTY or --yes" in capsys.readouterr().err


@pytest.mark.sqlite_only
def test_downgrade_prompt(empty_database, monkeypatch, capsys):
    schema.ensure_schema(explicit=True)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or "n")
    capsys.readouterr()
    assert cli.main(["db", "downgrade", "--to", PREVIOUS]) == 1
    assert capsys.readouterr().err.strip() == "Downgrade cancelled."
    assert prompts and f"from {HEAD} to {PREVIOUS}" in prompts[0]
    assert "oauth_grants" in inspect(empty_database).get_table_names()
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    capsys.readouterr()
    assert cli.main(["db", "downgrade", "--to", PREVIOUS]) == 0
    assert f"Schema downgraded from {HEAD} to {PREVIOUS}." in capsys.readouterr().out


def test_damaged_previous_release_gets_the_backup_advice(empty_database, monkeypatch):
    """A 1.7.x stamp without one of its own tables is damage, not a database to upgrade."""
    engine = empty_database
    previous_release_schema(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE bans")
    with pytest.raises(schema.DatabaseStartupError) as error:
        schema.ensure_schema(explicit=True)
    assert str(error.value) == (
        f"The database is marked as revision {PREVIOUS} but the table bans is missing. Restore a complete ASM backup."
    )
    assert "oauth_grants" not in inspect(engine).get_table_names()


@pytest.mark.sqlite_only
def test_downgrade_does_not_create_a_missing_file(monkeypatch, tmp_path, capsys):
    database.reset_engine_for_tests()
    path = tmp_path / "missing.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{path}")
    assert run(capsys, "downgrade", "--to", PREVIOUS, "--yes", code=1) == (
        "The database is not initialised; there is nothing to downgrade."
    )
    assert not path.exists()


# --- app_config (c200a001): upgrade origin, interruptions and the way back ---


def revision_of(engine):
    with engine.connect() as conn:
        return conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()


def has_app_config(engine):
    return "app_config" in inspect(engine).get_table_names()


def control_of(engine):
    """The stored control record, or None without the table or the row."""
    if not has_app_config(engine):
        return None
    with engine.connect() as conn:
        stored = conn.scalar(select(AppConfig.control).where(AppConfig.id == 0))
    return None if stored is None else control_record.parse(stored)


def write_control(engine, control, *, document=False, create=False):
    table = AppConfig.__table__
    with engine.begin() as conn:
        if create:
            table.create(conn)
        conn.execute(table.delete())
        if control is not None:
            conn.execute(table.insert().values(id=0, generation=0, control=control.dump(), updated_by="schema"))
        if document:
            conn.execute(
                table.insert().values(id=1, generation=1, schema_version=2, document="{}", updated_by="bootstrap")
            )


def delete_users(engine):
    with engine.begin() as conn:
        conn.exec_driver_sql("DELETE FROM users")


def marked(origin=control_record.FRESH, target=BEFORE_CONFIG):
    return control_record.ControlRecord("uninitialized", origin, downgrade_target=target)


def tables_of(engine):
    return set(inspect(engine).get_table_names()) - {"alembic_version"}


@contextmanager
def interrupted(moment, statement, occurrence=1):
    """Fail the schema command right before or right after one statement, like a killed process."""
    seen = 0

    def fail(conn, cursor, sql, params, context, many):
        nonlocal seen
        if statement in sql:
            seen += 1
            if seen == occurrence:
                raise RuntimeError("interrupted")

    name = f"{moment}_cursor_execute"
    event.listen(database.Engine, name, fail)
    try:
        with pytest.raises(schema.DatabaseStartupError, match="RuntimeError"):
            yield
    finally:
        event.remove(database.Engine, name, fail)


def refusal(action):
    with pytest.raises(schema.DatabaseStartupError) as error:
        action()
    return str(error.value)


@pytest.mark.parametrize("accounts", [True, False], ids=["users", "empty"])
def test_upgrade_records_the_origin(empty_database, accounts):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    if not accounts:
        delete_users(engine)
    assert schema.ensure_schema() == BEFORE_CONFIG
    origin = control_record.LEGACY_DATABASE if accounts else control_record.FRESH
    with engine.connect() as conn:
        (row,) = conn.execute(select(AppConfig.__table__)).mappings()
    assert json.loads(row["control"]) == {
        "format": 1,
        "mode": "uninitialized",
        "origin": origin,
        "source": None,
        "downgrade_target": None,
    }
    assert (row["id"], row["generation"], row["schema_version"], row["document"]) == (0, 0, None, None)
    assert row["updated_by"] == "schema" and row["updated_at"]
    # Accounts that disappear later never change it.
    delete_users(engine)
    schema.ensure_schema(explicit=True)
    assert control_of(engine).origin == origin


def test_fresh_database_records_fresh(empty_database):
    schema.ensure_schema()
    assert control_of(empty_database) == control_record.new(control_record.FRESH)


@pytest.mark.sqlite_only
@pytest.mark.parametrize("revision", [None, BEFORE_CONFIG], ids=["new", "upgrade"])
def test_pending_json_accounts_are_a_legacy_origin(empty_database, revision):
    if revision:
        previous_release_schema(empty_database, revision)
        delete_users(empty_database)
    path = constants.get_users_file()
    path.write_text(json.dumps({"users": [{"username": "old", "password_hash": "h"}]}))
    schema.ensure_schema()
    assert control_of(empty_database).origin == control_record.LEGACY_SQLITE_FILES
    # Classification only reads: no account exists until the import runs.
    assert count(empty_database, "users") == 0 and path.exists()


@pytest.mark.sqlite_only
@pytest.mark.parametrize(
    "name,content",
    [
        ("users.json", "{ broken"),
        ("users.json", "null"),
        ("users.json", '{"users": null}'),
        ("bans.json", '{"old": 5}'),
    ],
)
def test_unreadable_json_accounts_stop_before_the_schema_changes(empty_database, name, content):
    previous_release_schema(empty_database, BEFORE_CONFIG)
    delete_users(empty_database)
    constants.get_users_file().write_text(json.dumps({"users": [{"username": "old", "password_hash": "h"}]}))
    (constants.get_data_dir() / name).write_text(content)
    assert "cannot be imported" in refusal(schema.ensure_schema)
    assert revision_of(empty_database) == BEFORE_CONFIG and not has_app_config(empty_database)


@pytest.mark.parametrize(
    "moment,statement",
    [
        ("after", "CREATE TABLE app_config"),
        ("before", "INSERT INTO app_config"),
        ("after", "INSERT INTO app_config"),
        ("before", "UPDATE alembic_version"),
        ("after", "UPDATE alembic_version"),
    ],
    ids=["created", "control-before", "control-after", "revision-before", "revision-after"],
)
def test_interrupted_upgrade(empty_database, moment, statement):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    with interrupted(moment, statement):
        schema.ensure_schema()
    assert revision_of(engine) == BEFORE_CONFIG
    recorded = control_of(engine)
    if engine.name == "mysql":
        # Every MySQL DDL commits: the table stays, the record from its own COMMIT on.
        assert has_app_config(engine)
        assert (recorded is not None) == (statement == "UPDATE alembic_version")
    else:
        assert not has_app_config(engine)
    # A recorded origin wins over what the accounts say now; without one they are classified again.
    delete_users(engine)
    assert schema.ensure_schema() == BEFORE_CONFIG
    assert revision_of(engine) == HEAD
    assert control_of(engine) == control_record.new(
        control_record.LEGACY_DATABASE if recorded is not None else control_record.FRESH
    )


@pytest.mark.parametrize(
    "moment,statement,occurrence",
    [
        ("after", "CREATE TABLE oauth_grants", 1),
        ("before", "CREATE INDEX ix_oauth_grants_expires_at", 1),
        ("before", "UPDATE alembic_version", 1),
        ("after", "UPDATE alembic_version", 1),
        ("after", "CREATE TABLE app_config", 1),
        ("after", "INSERT INTO app_config", 1),
        ("before", "UPDATE alembic_version", 2),
        ("after", "UPDATE alembic_version", 2),
    ],
    ids=[
        "grants-created",
        "grants-index",
        "grants-revision-before",
        "grants-revision-after",
        "config-created",
        "config-control",
        "config-revision-before",
        "config-revision-after",
    ],
)
def test_interrupted_upgrade_over_two_revisions(empty_database, moment, statement, occurrence):
    engine = empty_database
    previous_release_schema(engine)
    with interrupted(moment, statement, occurrence):
        schema.ensure_schema()
    if engine.name == "mysql":
        # CREATE TABLE app_config commits the revision before it.
        assert revision_of(engine) == (BEFORE_CONFIG if has_app_config(engine) else PREVIOUS)
    else:
        # The whole run is one transaction: nothing of either revision stays.
        assert revision_of(engine) == PREVIOUS
        assert tables_of(engine) == schema._tables_at(PREVIOUS)
    assert count(engine, "users") == 1
    schema.ensure_schema()
    assert revision_of(engine) == HEAD
    assert tables_of(engine) == schema._TABLES
    assert control_of(engine) == control_record.new(control_record.LEGACY_DATABASE)
    assert count(engine, "users") == 1 and count(engine, "oauth_grants") == 0


@pytest.mark.sqlite_only
def test_interrupted_first_start_leaves_an_empty_sqlite_file(empty_database):
    with interrupted("after", "CREATE TABLE app_config"):
        schema.ensure_schema()
    assert inspect(empty_database).get_table_names() == []
    assert schema.ensure_schema() is None
    assert revision_of(empty_database) == HEAD


@pytest.mark.sqlite_only
def test_current_sqlite_schema_needs_no_writer_lock(empty_database, monkeypatch):
    """A check with nothing to migrate must not wait for another writer."""
    schema.ensure_schema()
    monkeypatch.setattr(schema.command, "upgrade", lambda *args: pytest.fail("entered the migration environment"))
    with closing(sqlite3.connect(empty_database.url.database, isolation_level=None)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        assert schema.ensure_schema() == HEAD
        assert schema.ensure_schema(explicit=True) == HEAD
        writer.execute("ROLLBACK")


@pytest.mark.sqlite_only
@pytest.mark.parametrize("case", ["complete", "no-index", "row", "other-shape"])
def test_grants_table_left_by_an_interrupted_1_8_upgrade(empty_database, case):
    """1.8.0 committed CREATE TABLE on its own on SQLite. Only its own empty table is replaced."""
    engine = empty_database
    previous_release_schema(engine)
    with engine.begin() as conn:
        if case == "other-shape":
            conn.exec_driver_sql("CREATE TABLE oauth_grants (id INTEGER NOT NULL PRIMARY KEY)")
        else:
            Base.metadata.tables["oauth_grants"].create(conn)
        if case == "no-index":
            conn.exec_driver_sql("DROP INDEX ix_oauth_grants_expires_at")
    if case == "row":
        insert_grant(engine)
    if case in ("complete", "no-index"):
        assert schema.ensure_schema() == PREVIOUS
        assert revision_of(engine) == HEAD
        assert len(inspect(engine).get_indexes("oauth_grants")) == 3
        assert count(engine, "users") == 1
        return
    assert "has a table oauth_grants that this upgrade did not create" in refusal(schema.ensure_schema)
    assert revision_of(engine) == PREVIOUS and not has_app_config(engine)
    assert count(engine, "oauth_grants") == (1 if case == "row" else 0)


@pytest.mark.parametrize("case", ["database", "managed", "no-document", "document-without-mode"])
def test_the_schema_step_leaves_the_configuration_state_alone(empty_database, monkeypatch, capsys, case):
    """Whether the rows can be used is decided when the configuration is read (`config.activate`)."""
    engine = empty_database
    schema.ensure_schema()
    mode = {"managed": "managed", "document-without-mode": "uninitialized"}.get(case, "database")
    stored = control_record.ControlRecord(mode, control_record.FRESH)
    write_control(engine, stored, document=case in ("database", "document-without-mode"))
    rows = count(engine, "app_config")
    for value in ("true", "false"):
        monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", value)
        assert schema.ensure_schema() == HEAD
    assert run(capsys, "status").splitlines()[1] == f"schema:    {HEAD} (up to date)"
    assert run(capsys, "migrate") == f"Schema is up to date ({HEAD})."
    assert control_of(engine) == stored and count(engine, "app_config") == rows


@pytest.mark.parametrize("recorded", [True, False], ids=["recorded", "empty"])
def test_leftover_table_is_reused(empty_database, recorded):
    """The state an interrupted MySQL upgrade leaves, on every engine."""
    previous_release_schema(empty_database, BEFORE_CONFIG)
    kept = control_record.new(control_record.LEGACY_SQLITE_FILES)
    write_control(empty_database, kept if recorded else None, create=True)
    assert schema.ensure_schema() == BEFORE_CONFIG
    assert control_of(empty_database) == (kept if recorded else control_record.new(control_record.LEGACY_DATABASE))


@pytest.mark.parametrize("case", ["other-table", "no-checks", "document", "bad-control"])
def test_unrecognized_app_config_is_kept_and_refused(empty_database, case):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    if case in ("other-table", "no-checks"):
        columns = {
            "other-table": "name VARCHAR(10)",
            "no-checks": "id INTEGER NOT NULL PRIMARY KEY, generation BIGINT NOT NULL, schema_version INTEGER, "
            "document TEXT, control TEXT, updated_at TIMESTAMP NOT NULL, updated_by VARCHAR(64) NOT NULL",
        }[case]
        with engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE TABLE app_config ({columns})")
            if case == "other-table":
                conn.exec_driver_sql("INSERT INTO app_config VALUES ('theirs')")
    else:
        write_control(engine, control_record.new(control_record.FRESH), document=case == "document", create=True)
        if case == "bad-control":
            with engine.begin() as conn:
                conn.exec_driver_sql("UPDATE app_config SET control = '{}'")
    rows = count(engine, "app_config")
    assert refusal(lambda: schema.ensure_schema(explicit=True)) == schema._FOREIGN_APP_CONFIG
    assert revision_of(engine) == BEFORE_CONFIG
    assert count(engine, "app_config") == rows


def test_head_without_a_control_record_is_damage(empty_database, capsys, monkeypatch):
    schema.ensure_schema()
    write_control(empty_database, None)
    expected = "The table app_config has no control record. Restore a complete ASM backup."
    for action in (("status",), ("migrate",), ("downgrade", "--to", BEFORE_CONFIG, "--yes")):
        assert run(capsys, *action, code=1) == expected
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    assert refusal(schema.ensure_schema) == expected


def test_interrupted_fresh_start_is_still_empty(disposable_database):
    """The control row alone is not data: the advice stays "drop and start again"."""
    with interrupted("after", "CREATE TABLE alembic_version"):
        schema.ensure_schema()
    if disposable_database.name == "mysql":
        assert control_of(disposable_database) == control_record.new(control_record.FRESH)
        assert "Drop ASM's tables and start again" in refusal(schema.ensure_schema)
    else:
        assert not inspect(disposable_database).get_table_names()


@pytest.mark.parametrize(
    "values",
    [
        {"id": 2, "control": "{}"},
        {"id": 0, "control": None},
        {"id": 0, "control": "{}", "generation": -1},
        {"id": 0, "control": "{}", "document": "{}"},
        {"id": 1, "document": "{}", "schema_version": None, "generation": 1},
        {"id": 1, "document": "{}", "schema_version": 2, "generation": 0},
        {"id": 1, "document": None, "schema_version": 2, "generation": 1},
        {"id": 1, "document": "{}", "schema_version": 2, "generation": 1, "control": "{}"},
    ],
    ids=["id", "no-control", "generation", "control-document", "version", "document-generation", "no-document", "both"],
)
def test_row_shape_is_checked_by_the_database(empty_database, values):
    schema.ensure_schema()
    write_control(empty_database, None)
    with pytest.raises(DBAPIError), empty_database.begin() as conn:
        conn.execute(AppConfig.__table__.insert().values(**{"generation": 0, "updated_by": "schema", **values}))


def plain_alembic():
    config = Config()
    config.set_main_option("script_location", "migrations")
    return config


@pytest.mark.sqlite_only
def test_plain_alembic_never_classifies_an_installation(empty_database):
    previous_release_schema(empty_database, BEFORE_CONFIG)
    with pytest.raises(RuntimeError, match="asm db migrate"):
        command.upgrade(plain_alembic(), "head")
    assert revision_of(empty_database) == BEFORE_CONFIG and not has_app_config(empty_database)


@pytest.mark.sqlite_only
def test_plain_alembic_on_an_empty_database(empty_database):
    command.upgrade(plain_alembic(), "head")
    assert control_of(empty_database) == control_record.new(control_record.FRESH)
    with pytest.raises(RuntimeError, match="asm db downgrade --to c180a001"):
        command.downgrade(plain_alembic(), "-1")
    assert revision_of(empty_database) == HEAD and has_app_config(empty_database)


def test_downgrade_to_previous_release(empty_database, capsys):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    insert_grant(engine)
    schema.ensure_schema()
    assert run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes") == (
        f"Schema downgraded from {HEAD} to {BEFORE_CONFIG}.\nDropped: app_config."
    )
    assert set(inspect(engine).get_table_names()) == schema._tables_at(BEFORE_CONFIG) | {"alembic_version"}
    assert revision_of(engine) == BEFORE_CONFIG
    # Only the new table goes: connected MCP apps stay connected.
    assert count(engine, "users") == 1 and count(engine, "oauth_grants") == 1
    assert run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes") == f"Schema is already at {BEFORE_CONFIG}."
    assert run(capsys, "migrate") == f"Schema upgraded from {BEFORE_CONFIG} to {HEAD}."
    assert control_of(engine).origin == control_record.LEGACY_DATABASE


@pytest.mark.parametrize("target", [BEFORE_CONFIG, PREVIOUS])
@pytest.mark.parametrize(
    "moment,statement",
    [
        ("before", "UPDATE app_config"),
        ("after", "UPDATE app_config"),
        ("before", "UPDATE alembic_version"),
        ("after", "UPDATE alembic_version"),
        ("before", "DROP TABLE app_config"),
        ("after", "DROP TABLE app_config"),
    ],
    ids=["mark-before", "mark-after", "revision-before", "revision-after", "drop-before", "drop-after"],
)
def test_interrupted_downgrade(empty_database, monkeypatch, capsys, moment, statement, target):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    schema.ensure_schema()
    with interrupted(moment, statement):
        schema.downgrade_schema(target)
    control = control_of(engine)
    if statement == "UPDATE app_config":
        # Nothing happened yet: this version still starts.
        assert control.downgrade_target is None
        assert schema.ensure_schema() == HEAD
    elif control is not None:
        assert control == marked(control_record.LEGACY_DATABASE, target)
        assert revision_of(engine) == (HEAD if statement == "UPDATE alembic_version" else target)
        assert_only_the_downgrade_continues(monkeypatch, capsys, target)
    else:
        assert (moment, statement) == ("after", "DROP TABLE app_config")
        assert revision_of(engine) == target
    assert_downgrade_finishes_and_upgrades_again(engine, capsys, target)


def assert_only_the_downgrade_continues(monkeypatch, capsys, target):
    expected = schema._unfinished_downgrade(target)
    assert f"asm db downgrade --to {target} --yes" in expected
    for value in ("true", "false"):
        monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", value)
        assert refusal(schema.ensure_schema) == expected
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "true")
    for action in ("status", "migrate"):
        assert run(capsys, action, code=1) == expected


def assert_downgrade_finishes_and_upgrades_again(engine, capsys, target):
    run(capsys, "downgrade", "--to", target, "--yes")
    assert revision_of(engine) == target
    assert tables_of(engine) == schema._tables_at(target)
    assert count(engine, "users") == 1
    assert schema.ensure_schema() == target
    assert revision_of(engine) == HEAD and tables_of(engine) == schema._TABLES
    assert control_of(engine) == control_record.new(control_record.LEGACY_DATABASE)
    assert count(engine, "users") == 1


@pytest.mark.parametrize(
    "moment,statement,occurrence",
    [
        ("before", "DROP TABLE oauth_grants", 1),
        ("after", "DROP TABLE oauth_grants", 1),
        ("before", "UPDATE alembic_version", 2),
        ("after", "UPDATE alembic_version", 2),
    ],
    ids=["grants-before", "grants-after", "revision-before", "revision-after"],
)
def test_interrupted_downgrade_of_the_grants(empty_database, monkeypatch, capsys, moment, statement, occurrence):
    """The second half of the way to 1.7.x: the mark must outlive the DROP that MySQL commits."""
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    insert_grant(engine)
    schema.ensure_schema()
    with interrupted(moment, statement, occurrence):
        schema.downgrade_schema(PREVIOUS)
    assert revision_of(engine) == BEFORE_CONFIG
    assert control_of(engine) == marked(control_record.LEGACY_DATABASE, PREVIOUS)
    dropped = engine.name == "mysql" and (moment, statement) != ("before", "DROP TABLE oauth_grants")
    assert ("oauth_grants" in tables_of(engine)) != dropped
    assert_only_the_downgrade_continues(monkeypatch, capsys, PREVIOUS)
    # There is no way back up: the grants may be gone already.
    assert run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes", code=1) == schema._unfinished_downgrade(PREVIOUS)
    assert_downgrade_finishes_and_upgrades_again(engine, capsys, PREVIOUS)
    assert count(engine, "oauth_grants") == 0


@pytest.mark.parametrize("mark", [None, BEFORE_CONFIG, PREVIOUS], ids=["no-table", "c180a001", "c131a001"])
def test_missing_grants_are_damage_without_the_exact_mark(empty_database, capsys, mark):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    if mark:
        write_control(engine, marked(control_record.LEGACY_DATABASE, mark), create=True)
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE oauth_grants")
    if mark == PREVIOUS:
        assert refusal(schema.ensure_schema) == schema._unfinished_downgrade(PREVIOUS)
        assert_downgrade_finishes_and_upgrades_again(engine, capsys, PREVIOUS)
        return
    expected = (
        f"The database is marked as revision {BEFORE_CONFIG} but the table oauth_grants is missing. "
        "Restore a complete ASM backup."
    )
    assert refusal(schema.ensure_schema) == expected
    for target in (BEFORE_CONFIG, PREVIOUS):
        assert run(capsys, "downgrade", "--to", target, "--yes", code=1) == expected
    assert revision_of(engine) == BEFORE_CONFIG and has_app_config(engine) == bool(mark)


@pytest.mark.parametrize("revision", [HEAD, BEFORE_CONFIG])
def test_unfinished_downgrade_may_go_further_down(empty_database, capsys, revision):
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    if revision == HEAD:
        schema.ensure_schema()
    write_control(engine, marked(control_record.LEGACY_DATABASE), create=revision == BEFORE_CONFIG)
    assert_downgrade_finishes_and_upgrades_again(engine, capsys, PREVIOUS)


@pytest.mark.sqlite_only
def test_every_downgrade_target_can_be_recorded():
    assert schema.downgrade_targets() == control_record.DOWNGRADE_TARGETS


@pytest.mark.parametrize("revision", [HEAD, BEFORE_CONFIG])
def test_marked_downgrade_resumes(empty_database, monkeypatch, capsys, revision):
    """The prompt and the command both work on a schema every other command refuses."""
    engine = empty_database
    previous_release_schema(engine, BEFORE_CONFIG)
    if revision == HEAD:
        schema.ensure_schema()
    write_control(engine, marked(), create=revision == BEFORE_CONFIG)
    assert refusal(schema.ensure_schema) == schema._unfinished_downgrade(BEFORE_CONFIG)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["db", "downgrade", "--to", BEFORE_CONFIG]) == 0
    assert f"Schema downgraded from {HEAD} to {BEFORE_CONFIG}.\nDropped: app_config." in capsys.readouterr().out
    assert revision_of(engine) == BEFORE_CONFIG and not has_app_config(engine)


@pytest.mark.parametrize("target", [BEFORE_CONFIG, PREVIOUS])
def test_downgrade_checks_the_catalog_before_the_drop(disposable_database, capsys, target):
    engine = disposable_database
    previous_release_schema(engine, BEFORE_CONFIG)
    write_control(engine, marked(target=target), create=True)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE bans DROP COLUMN reason")
    assert run(capsys, "downgrade", "--to", target, "--yes", code=1) == (
        f"The schema does not match revision {target}; app_config was kept. Restore a complete ASM backup."
    )
    assert control_of(engine) == marked(target=target)


@pytest.mark.parametrize("case", ["mode", "document"])
@pytest.mark.parametrize("target", [BEFORE_CONFIG, PREVIOUS])
def test_downgrade_refuses_stored_configuration(empty_database, capsys, case, target):
    schema.ensure_schema()
    control = control_record.ControlRecord("managed" if case == "mode" else "uninitialized", control_record.FRESH)
    write_control(empty_database, control, document=case == "document")
    assert run(capsys, "downgrade", "--to", target, "--yes", code=1) == (
        "The database holds configuration, which the older release cannot read. Export it with asm config "
        "prepare-rollback, then run the downgrade again with --config-file."
    )
    assert revision_of(empty_database) == HEAD
    assert control_of(empty_database) == control


def test_downgrade_refuses_an_unfinished_upgrade(empty_database, capsys):
    """Without the mark the leftover belongs to an upgrade; the downgrade never guesses."""
    previous_release_schema(empty_database, BEFORE_CONFIG)
    write_control(empty_database, control_record.new(control_record.FRESH), create=True)
    assert run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes", code=1) == schema._UNFINISHED_UPGRADE
    assert has_app_config(empty_database)
    run(capsys, "migrate")
    run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes")
    assert not has_app_config(empty_database)


UNFINISHED_CONFIGURATION = (
    "Configuration downgrade is incomplete. Keep ASM stopped and rerun the downgrade command with the same "
    "configuration file."
)
MISMATCH = "The selected file does not match the current ASM 1.8 configuration export. Export again before downgrade."
SETTINGS = {"roles": [{"name": "Default", "type": "default"}], "max_file_size": 2048}


def store_configuration(engine, settings=SETTINGS, *, generation=3):
    """Database mode as a running 2.0 leaves it."""
    stored = {
        "schema_version": 2,
        "config": settings,
        "protection": {"format": 1, "key_check": None, "endpoint_exception_tag": None, "sse_roles": {}},
    }
    control = control_record.ControlRecord("database", control_record.LEGACY_DATABASE)
    table = AppConfig.__table__
    with engine.begin() as conn:
        conn.execute(table.delete())
        conn.execute(table.insert().values(id=0, generation=generation, control=control.dump(), updated_by="console"))
        conn.execute(
            table.insert().values(
                id=1, generation=generation, schema_version=2, document=json.dumps(stored), updated_by="console"
            )
        )


def configured_release(engine, path, capsys):
    """An installation with accounts, an OAuth grant, stored configuration and its 1.8 export at `path`."""
    previous_release_schema(engine, BEFORE_CONFIG)
    insert_grant(engine)
    schema.ensure_schema()
    store_configuration(engine)
    assert cli.main(["config", "prepare-rollback", "--to", "1.8", "--output", str(path), "--yes"]) == 0
    capsys.readouterr()


CONFIGURED_INTERRUPTIONS = {
    f"{name}-{target}": (*case, target)
    for name, case in {
        "mark-before": ("before", "UPDATE app_config", 1),
        "mark-after": ("after", "UPDATE app_config", 1),
        "revision-before": ("before", "UPDATE alembic_version", 1),
        "revision-after": ("after", "UPDATE alembic_version", 1),
        "grants-after": ("after", "DROP TABLE oauth_grants", 1),
        "second-revision-after": ("after", "UPDATE alembic_version", 2),
        "drop-before": ("before", "DROP TABLE app_config", 1),
        "drop-after": ("after", "DROP TABLE app_config", 1),
    }.items()
    for target in (BEFORE_CONFIG, PREVIOUS)
    # Only the way to 1.7.x passes a second revision and drops the grants.
    if target == PREVIOUS or name not in ("grants-after", "second-revision-after")
}


@pytest.mark.parametrize(
    "moment,statement,occurrence,target", CONFIGURED_INTERRUPTIONS.values(), ids=CONFIGURED_INTERRUPTIONS
)
def test_interrupted_downgrade_keeps_the_configuration(
    empty_database, tmp_path, capsys, moment, statement, occurrence, target
):
    """Every step of the protocol: the stored configuration outlives it until the last one."""
    engine = empty_database
    path = tmp_path / "config-1.8.json"
    configured_release(engine, path, capsys)

    def check(query):
        config.console().require_rollback_export(query, path)

    with interrupted(moment, statement, occurrence):
        schema.downgrade_schema(target, check_export=check)
    command = ("downgrade", "--to", target, "--yes")
    control = control_of(engine)
    if control is not None:
        started = statement != "UPDATE app_config"
        assert control.mode == "database"
        assert control.downgrade_target == (target if started else None)
        assert count(engine, "app_config") == 2
        if started:
            for action in ("status", "migrate"):
                assert run(capsys, action, code=1) == UNFINISHED_CONFIGURATION
            assert refusal(schema.ensure_schema) == UNFINISHED_CONFIGURATION
            assert run(capsys, *command, code=1) == UNFINISHED_CONFIGURATION
        # A resumed run proves the export again before it goes on.
        other = tmp_path / "other.json"
        other.write_text(path.read_text(encoding="utf-8").replace("2048", "2049"), encoding="utf-8")
        assert run(capsys, *command, "--config-file", str(other), code=1) == MISMATCH
        assert control_of(engine) == control and count(engine, "app_config") == 2
    run(capsys, *command, "--config-file", str(path), "--if-generation", "3")
    assert revision_of(engine) == target and tables_of(engine) == schema._tables_at(target)
    assert count(engine, "users") == 1
    if target == BEFORE_CONFIG:
        assert count(engine, "oauth_grants") == 1


def test_downgrade_needs_the_current_export(empty_database, tmp_path, capsys):
    engine = empty_database
    path = tmp_path / "config-1.8.json"
    configured_release(engine, path, capsys)
    command = ("downgrade", "--to", BEFORE_CONFIG, "--yes", "--config-file")
    assert run(capsys, *command, str(path), "--if-generation", "2", code=1) == (
        "The stored configuration is at generation 3, not at the one this command expects. Inspect it and run the "
        "command again. Nothing was changed."
    )
    repeated = tmp_path / "repeated.json"
    repeated.write_text('{"roles": [], "roles": []}', encoding="utf-8")
    assert run(capsys, *command, str(repeated), code=1) == "Configuration refused: an object repeats a key."
    assert run(capsys, *command, str(tmp_path / "missing.json"), code=1).startswith("Cannot read ")
    # Saved after the export: that change would be lost.
    store_configuration(engine, {**SETTINGS, "max_file_size": 4096}, generation=4)
    assert run(capsys, *command, str(path), code=1) == MISMATCH
    assert revision_of(engine) == HEAD and control_of(engine).downgrade_target is None
    # Only the content counts, not how the file is written.
    exported = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**exported, "max_file_size": 4096}, sort_keys=True), encoding="utf-8")
    assert run(capsys, *command, str(path)) == (
        f"Schema downgraded from {HEAD} to {BEFORE_CONFIG}.\nDropped: app_config."
    )


def writer_lock_is_taken(engine):
    """Try the common writer lock on a connection of its own, without waiting."""
    if engine.dialect.name == "sqlite":
        with closing(sqlite3.connect(engine.url.database, timeout=0)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                return True
            return False
    with engine.connect() as conn:
        try:
            conn.exec_driver_sql("SELECT version_num FROM alembic_version FOR UPDATE NOWAIT")
        except DBAPIError:
            return True
        return False


def test_a_publication_cannot_slip_between_the_check_and_the_mark(empty_database, tmp_path, capsys, monkeypatch):
    """Another console publishes right after the export was proved current: it must not be lost silently."""
    engine = empty_database
    path = tmp_path / "config-1.8.json"
    configured_release(engine, path, capsys)
    value = tmp_path / "value.json"
    value.write_text("14", encoding="utf-8")
    console = config.console()
    proposal = console.propose_set("/mcp_oauth/grant_days", value)
    at_the_lock = Event()
    seen = {}

    def publish():
        try:
            seen["outcome"] = console.commit(proposal)
        except Exception as error:
            seen["outcome"] = error

    publisher = Thread(target=publish)
    begin_write, move_revision = database.begin_write, schema._move_revision

    def announced(session):
        if current_thread() is publisher:
            at_the_lock.set()
        begin_write(session)

    def check(query):
        console.require_rollback_export(query, path)
        # Before the publisher starts, so only the downgrade can hold it.
        seen["locked"] = writer_lock_is_taken(engine)
        publisher.start()
        seen["competed"] = at_the_lock.wait(10)

    def after_the_mark(*args):
        publisher.join(30)
        move_revision(*args)

    monkeypatch.setattr(database, "begin_write", announced)
    monkeypatch.setattr(schema, "_move_revision", after_the_mark)
    assert not writer_lock_is_taken(engine)
    schema.downgrade_schema(BEFORE_CONFIG, check_export=check)
    assert seen["locked"] and seen["competed"]
    assert isinstance(seen["outcome"], configuration.ConfigUnavailable)
    assert str(seen["outcome"]) == "a schema downgrade did not finish"
    assert revision_of(engine) == BEFORE_CONFIG


def test_downgrade_from_managed_mode(empty_database, tmp_path, capsys, monkeypatch):
    """The managed file is not what 1.8 reads, so the export is needed here too."""
    engine = empty_database
    schema.ensure_schema()
    write_control(engine, control_record.ControlRecord("managed", control_record.FRESH))
    managed = {"schema_version": 2, "roles": [{"name": "Team", "type": "profile", "profile_name": "team"}]}
    config.CONFIG_FILE.write_text(json.dumps(managed), encoding="utf-8")
    command = ("downgrade", "--to", BEFORE_CONFIG, "--yes", "--config-file")
    assert run(capsys, *command, str(config.CONFIG_FILE), code=1) == MISMATCH
    path = tmp_path / "config-1.8.json"
    assert cli.main(["config", "prepare-rollback", "--to", "1.8", "--output", str(path), "--yes"]) == 0
    run(capsys, *command, str(path))
    assert json.loads(path.read_text(encoding="utf-8"))["roles"] == [{**managed["roles"][0], "allowed_buckets": None}]


def test_downgrade_without_stored_configuration_takes_no_file(empty_database, tmp_path, capsys):
    schema.ensure_schema()
    path = tmp_path / "config-1.8.json"
    path.write_text("{}", encoding="utf-8")
    assert run(capsys, "downgrade", "--to", BEFORE_CONFIG, "--yes", "--config-file", str(path), code=1) == (
        "The database holds no configuration, so there is no export to compare. Run the downgrade without "
        "--config-file."
    )
    assert revision_of(empty_database) == HEAD and control_of(empty_database).downgrade_target is None
