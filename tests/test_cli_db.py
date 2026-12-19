"""Database commands and the startup policy share one schema state machine."""

import json
import logging
import os
import sqlite3
from contextlib import closing

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from another_s3_manager import cli, constants, database, schema

BEHIND = "The database schema is not up to date and ASM_DB_MIGRATE_ON_START is false. Stop ASM and run: asm db migrate"
INVALID = "ASM_DB_MIGRATE_ON_START must be true or false."
CREATED = "Schema created at c200a001."
CURRENT = "Schema is up to date (c200a001)."
EMPTY_ROWS = "rows:      users 0, user_roles 0, api_tokens 0, bans 0, user_identities 0, oidc_login_transactions 0, oauth_grants 0"


@pytest.fixture
def sqlite_path(tmp_path, monkeypatch):
    # The autouse database has model tables but no Alembic revision.
    database.reset_engine_for_tests()
    directory = tmp_path / ("cli # %" if os.name == "nt" else "cli # % ?")
    monkeypatch.setenv("DATA_DIR", str(directory))
    return directory / "another_s3_manager.db"


def run(capsys, action, code=0):
    capsys.readouterr()
    assert cli.main(["db", action]) == code
    captured = capsys.readouterr()
    if code:
        assert not captured.out
        return captured.err.rstrip()
    assert not captured.err
    return captured.out.rstrip()


@pytest.mark.sqlite_only
def test_version_and_usage(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setenv("DATABASE_URL", "invalid")
    monkeypatch.setattr(constants, "APP_VERSION", "1.5.0")
    with pytest.raises(SystemExit) as result:
        cli.main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out == "asm 1.5.0\n"
    for args in ([], ["db"], ["db", "copy"], ["db", "status", "--unknown"]):
        with pytest.raises(SystemExit) as result:
            cli.main(args)
        assert result.value.code == 2


@pytest.mark.sqlite_only
def test_missing_sqlite(sqlite_path, capsys, monkeypatch):
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    assert run(capsys, "status") == f"database:  sqlite at {sqlite_path}\nschema:    not initialised"
    assert not sqlite_path.parent.exists()
    with pytest.raises(schema.DatabaseStartupError) as error:
        schema.ensure_schema()
    assert str(error.value) == BEHIND
    assert not sqlite_path.exists()
    assert run(capsys, "migrate") == CREATED
    schema.ensure_schema()
    assert run(capsys, "migrate") == CURRENT
    assert run(capsys, "status").splitlines()[1:] == ["schema:    c200a001 (up to date)", EMPTY_ROWS]


@pytest.mark.sqlite_only
@pytest.mark.parametrize("value", ["", "yes", "0", "1", "invalid"])
def test_invalid_startup_option(sqlite_path, monkeypatch, caplog, value):
    check_startup_refusal(monkeypatch, caplog, value, INVALID)
    assert not sqlite_path.exists()


def check_startup_refusal(monkeypatch, caplog, value, expected):
    from another_s3_manager import main

    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", value)
    monkeypatch.setattr(main.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(main.logger, "propagate", False)
    monkeypatch.setattr(main.logger, "disabled", False)
    with pytest.raises(SystemExit) as error:
        main.run_startup_tasks()
    assert error.value.code == 1
    errors = [r for r in caplog.records if r.levelno == logging.CRITICAL]
    assert [r.getMessage() for r in errors] == [expected]
    assert errors[0].exc_info is None


@pytest.mark.sqlite_only
def test_refuse_startup_without_creating_file(sqlite_path, monkeypatch, caplog):
    check_startup_refusal(monkeypatch, caplog, "false", BEHIND)
    assert not sqlite_path.exists()


@pytest.mark.sqlite_only
def test_status_next_to_missing_config(tmp_path, monkeypatch, capsys):
    config = tmp_path / "not-created" / "config.json"
    monkeypatch.delenv("DATA_DIR")
    monkeypatch.setenv("S3_FILE_MANAGER_CONFIG", str(config))
    monkeypatch.setattr(constants, "CONFIG_FILE", config)
    path = config.parent / "another_s3_manager.db"
    assert run(capsys, "status") == f"database:  sqlite at {path}\nschema:    not initialised"
    assert not config.parent.exists()


@pytest.mark.sqlite_only
def test_explicit_migration_ignores_invalid_startup_option(sqlite_path, monkeypatch, capsys):
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "invalid")
    assert run(capsys, "status").endswith("not initialised")
    assert run(capsys, "migrate") == CREATED


@pytest.mark.sqlite_only
@pytest.mark.parametrize("explicit", [True, False])
def test_sqlite_upgrade(sqlite_path, monkeypatch, capsys, explicit):
    config = Config()
    config.set_main_option("script_location", "migrations")
    command.upgrade(config, "35173f08b83b")
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    with pytest.raises(schema.DatabaseStartupError) as error:
        schema.ensure_schema()
    assert str(error.value) == BEHIND
    assert run(capsys, "status").splitlines()[1] == "schema:    35173f08b83b (behind: run asm db migrate)"
    if explicit:
        assert run(capsys, "migrate") == "Schema upgraded from 35173f08b83b to c200a001."
    else:
        monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "true")
        schema.ensure_schema()
    assert run(capsys, "migrate") == CURRENT


def snapshot(directory):
    return {p.name: (p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes()) for p in directory.iterdir()}


@pytest.mark.sqlite_only
@pytest.mark.parametrize("mode", ["wal", "delete"])
def test_status_preserves_installation(sqlite_path, monkeypatch, capsys, mode):
    schema.ensure_schema()
    with closing(sqlite3.connect(sqlite_path)) as writer:
        assert writer.execute(f"PRAGMA journal_mode={mode}").fetchone() == (mode,)
    config = sqlite_path.parent / "config.json"
    config.write_text(json.dumps({"data_dir": str(sqlite_path.parent), "roles": []}), encoding="utf-8")
    monkeypatch.setattr(constants, "CONFIG_FILE", config)
    monkeypatch.setenv("S3_FILE_MANAGER_CONFIG", str(config))
    monkeypatch.delenv("DATA_DIR")
    monkeypatch.setattr(database, "create_engine", lambda *a, **kw: pytest.fail("status opened a SQLite engine"))
    before = snapshot(sqlite_path.parent)
    assert run(capsys, "status").splitlines() == [
        f"database:  sqlite at {sqlite_path}",
        "schema:    c200a001 (up to date)",
        EMPTY_ROWS,
    ]
    assert snapshot(sqlite_path.parent) == before
    with closing(sqlite3.connect(sqlite_path)) as reader:
        assert reader.execute("PRAGMA journal_mode").fetchone() == (mode,)


@pytest.mark.sqlite_only
def test_status_reads_live_wal_in_one_transaction(sqlite_path, monkeypatch, capsys):
    schema.ensure_schema()
    statements = []
    connect = sqlite3.connect
    with closing(connect(sqlite_path)) as writer:
        writer.execute("PRAGMA journal_mode=wal")
        writer.execute("INSERT INTO oidc_login_transactions (state_hash, expires_at) VALUES ('a', 100)")
        writer.commit()

        def trace(sql):
            statements.append(sql)
            if "COUNT" in sql.upper() and "users" in sql:
                writer.execute("INSERT INTO oidc_login_transactions (state_hash, expires_at) VALUES ('b', 200)")
                writer.commit()

        def open_reader(filename, **kwargs):
            assert filename == sqlite_path.as_uri() + "?mode=ro"
            assert kwargs["uri"]
            reader = connect(filename, **kwargs)
            reader.set_trace_callback(trace)
            return reader

        monkeypatch.setattr(sqlite3, "connect", open_reader)
        assert run(capsys, "status").endswith("oidc_login_transactions 1, oauth_grants 0")
        assert writer.execute("SELECT COUNT(*) FROM oidc_login_transactions").fetchone() == (2,)
        assert statements[0] == "BEGIN"
        assert statements.count("BEGIN") == 1
        assert not any("PRAGMA" in sql.upper() for sql in statements)


@pytest.fixture
def empty_database(request, monkeypatch, tmp_path):
    if database.get_engine().dialect.name != "sqlite":
        return request.getfixturevalue("disposable_database")
    database.reset_engine_for_tests()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'empty.db'}")
    return database.get_engine()


def test_database_commands(empty_database, capsys, monkeypatch, mocker):
    engine = empty_database
    lock = mocker.spy(schema, "_migration_lock")
    upgrade = mocker.spy(command, "upgrade")
    assert inspect(engine).get_table_names() == []
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "false")
    assert run(capsys, "status").endswith("schema:    not initialised")
    lock.assert_not_called()
    with pytest.raises(schema.DatabaseStartupError) as error:
        schema.ensure_schema()
    assert str(error.value) == BEHIND
    assert inspect(engine).get_table_names() == []
    upgrade.assert_not_called()
    assert run(capsys, "migrate") == CREATED
    upgrade.reset_mock()
    schema.ensure_schema()
    upgrade.assert_not_called()
    if engine.name != "sqlite":
        assert lock.call_count == 3
    lock.reset_mock()
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO oidc_login_transactions (state_hash, expires_at) VALUES ('a', '2030-01-01 00:00:00')"
        )
    lines = run(capsys, "status").splitlines()
    lock.assert_not_called()
    if engine.name == "sqlite":
        assert lines[0] == f"database:  sqlite at {engine.url.database}"
    else:
        assert lines[0].startswith(f"database:  {engine.name} ")
        assert lines[0].endswith(f" at {engine.url.host}:{engine.url.port}/{engine.url.database}")
        assert "://" not in lines[0] and "@" not in lines[0]
    assert lines[1:] == [
        "schema:    c200a001 (up to date)",
        "rows:      users 0, user_roles 0, api_tokens 0, bans 0, user_identities 0, oidc_login_transactions 1, oauth_grants 0",
    ]
    assert run(capsys, "migrate") == CURRENT
    monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", "true")
    schema.ensure_schema()


def test_server_rejects_sqlite_history(disposable_database, capsys):
    with disposable_database.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
        conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('35173f08b83b')")
    for action in ("status", "migrate"):
        assert run(capsys, action, 1) == (
            "The database schema is at revision 35173f08b83b, which this ASM version does not know. "
            "A newer ASM created it: run that version or restore a backup."
        )


def test_mysql_requires_innodb(disposable_database, capsys):
    if disposable_database.name != "mysql":
        pytest.skip("MySQL storage engine")
    schema.ensure_schema()
    with disposable_database.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE alembic_version ENGINE=MyISAM")
    for action in ("status", "migrate"):
        assert run(capsys, action, 1) == (
            "The table alembic_version uses the storage engine MyISAM. ASM needs InnoDB for every table."
        )


@pytest.mark.parametrize(
    "case,expected",
    [
        (
            "partial",
            "The database has tables with ASM's names (users) but no ASM schema version. They are all empty: drop them and start again.",
        ),
        (
            "missing",
            "The database is marked as revision c200a001 but the table api_tokens is missing. Restore a complete ASM backup.",
        ),
        (
            "unknown",
            "The database schema is at revision future, which this ASM version does not know. A newer ASM created it: run that version or restore a backup.",
        ),
        (
            "zero",
            "The schema was created incompletely (the schema version table is empty). Drop ASM's tables and start again.",
        ),
        ("multiple", "The schema version table has 2 rows; ASM needs exactly one. Restore a complete ASM backup."),
    ],
    ids=["partial", "missing", "unknown", "zero", "multiple"],
)
def test_broken_schema(empty_database, monkeypatch, capsys, case, expected):
    with empty_database.begin() as conn:
        if case == "partial":
            conn.exec_driver_sql("CREATE TABLE users (id INTEGER)")
        else:
            conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
            if case == "missing":
                conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('c200a001')")
            elif case == "unknown":
                conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('future')")
            elif case == "multiple":
                conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('a'), ('b')")
    for value in ("true", "false"):
        monkeypatch.setenv("ASM_DB_MIGRATE_ON_START", value)
        with pytest.raises(schema.DatabaseStartupError) as error:
            schema.ensure_schema()
        assert str(error.value) == expected
    if case == "zero":
        expected = "The schema version table has 0 rows; ASM needs exactly one. Restore a complete ASM backup."
    for action in ("status", "migrate"):
        assert run(capsys, action, 1) == expected
    assert inspect(empty_database).get_table_names() == ["users" if case == "partial" else "alembic_version"]


@pytest.mark.sqlite_only
@pytest.mark.parametrize("action", ["status", "migrate"])
def test_bad_url_and_database_file_precedence(monkeypatch, tmp_path, capsys, action):
    secret = tmp_path / "url"
    secret.write_text("invalid:p%40ss%2Fword")
    monkeypatch.setenv("DATABASE_URL_FILE", str(secret))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'fallback.db'}")
    assert run(capsys, action, 1) == "DATABASE_URL is not a valid database URL."
    assert not (tmp_path / "fallback.db").exists()


@pytest.mark.sqlite_only
@pytest.mark.parametrize("action", ["status", "migrate"])
def test_server_failures(monkeypatch, mocker, capsys, action, caplog):
    database.reset_engine_for_tests()
    for key in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE"):
        monkeypatch.delenv(key, raising=False)
    url = "postgresql://asm:p%40ss%2Fword@db/example"
    monkeypatch.setenv("DATABASE_URL", url)
    dialect = type(database.get_engine().dialect)
    connect = mocker.patch.object(dialect, "connect")
    cursor = connect.return_value.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = ("140000", "14.0", "UTF8")
    assert run(capsys, action, 1) == "PostgreSQL 14.0 is not supported. ASM needs PostgreSQL 15 or newer."
    connect.side_effect = OSError(url)
    clock = mocker.Mock()
    clock.monotonic.side_effect = lambda: clock.sleep.call_count * 2
    monkeypatch.setattr(database, "time", clock)
    assert run(capsys, action, 1) == "Cannot connect to the database at db:5432/example after 30 s (OSError)."
    assert "p%40ss" not in caplog.text and "p@ss" not in caplog.text


@pytest.mark.sqlite_only
@pytest.mark.parametrize("backend", ["postgresql", "mysql"])
def test_status_only_queries_the_server(monkeypatch, mocker, capsys, backend):
    database.reset_engine_for_tests()
    for key in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("DATABASE_URL", f"{backend}://asm:p%40ss@db/example")
    dialect = type(database.get_engine().dialect)
    connection = mocker.patch.object(dialect, "connect").return_value
    cursor = connection.cursor.return_value.__enter__.return_value
    if backend == "postgresql":
        cursor.fetchone.return_value = ("170002", "17.2 (Debian)", "UTF8")
        target = "postgresql 17.2 at db:5432/example"
    else:
        cursor.fetchone.side_effect = [("8.4.0",), (16384,)]
        target = "mysql 8.4.0 at db:3306/example"
    cursor.fetchall.return_value = []
    assert run(capsys, "status") == f"database:  {target}\nschema:    not initialised"
    statements = [call.args[0].upper() for call in cursor.execute.call_args_list]
    assert len(statements) >= 2
    for sql in statements:
        assert sql.startswith("SELECT ") and "LOCK" not in sql and "FOR UPDATE" not in sql
    connection.commit.assert_not_called()
    connection.close.assert_called_once()
