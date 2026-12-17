"""Upgrade a previous release's schema and downgrade back to it, on every engine (1.8.0)."""

import logging

import pytest
from sqlalchemy import inspect, text

from another_s3_manager import cli, database, schema
from another_s3_manager.models import Base

PREVIOUS = "c131a001"
HEAD = "c180a001"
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


def previous_release_schema(engine):
    """What 1.7.x leaves behind: its tables (every model but oauth_grants) and its stamp."""
    with engine.begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name != "oauth_grants"])
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)")
        conn.exec_driver_sql(f"INSERT INTO alembic_version VALUES ('{PREVIOUS}')")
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
    if engine.name != "sqlite":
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
        f"Schema downgraded from {HEAD} to {PREVIOUS}.\nDropped: oauth_grants."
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
    assert schema.downgrade_targets() == (PREVIOUS,)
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
