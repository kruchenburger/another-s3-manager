"""Drive the real startup adapter without starting a web server."""

import logging
import multiprocessing
import time

import pytest
from sqlalchemy import event, inspect

from another_s3_manager import constants, database, users


@pytest.fixture
def startup(app_client, monkeypatch, tmp_path):
    from another_s3_manager import main

    if database.get_engine().dialect.name == "sqlite":
        # The autouse SQLite database has tables from metadata but no revision.
        database.reset_engine_for_tests()
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'startup.db'}")
    return main


def test_startup_order_and_lazy_admin(startup, app_client, monkeypatch):
    from another_s3_manager import migration

    calls = []

    def observe(module, name):
        original = getattr(module, name)

        def run(**kwargs):
            calls.append(name)
            return original(**kwargs)

        monkeypatch.setattr(module, name, run)

    observe(startup, "_run_alembic_upgrade")
    observe(migration, "migrate_json_if_needed")
    observe(startup, "_report_dangling_role_grants")
    observe(startup, "_migrate_legacy_default_role")
    observe(startup, "sync_admin_password_from_env")
    startup.run_startup_tasks()
    assert calls == [
        "_run_alembic_upgrade",
        "migrate_json_if_needed",
        "_report_dangling_role_grants",
        "_migrate_legacy_default_role",
        "sync_admin_password_from_env",
    ]
    assert users.get_user_by_username("admin") is None
    response = app_client.post("/api/login", data={"username": "admin", "password": "admin123"})
    assert response.status_code == 200
    assert users.get_user_by_username("admin")["is_admin"]
    assert users.count_users() == 1


def test_server_skips_legacy_json(server_schema, startup, caplog, monkeypatch):
    from another_s3_manager import migration

    paths = [constants.get_users_file(), constants.get_bans_file()]
    for path in paths:
        path.write_text("invalid JSON must not be read")
    monkeypatch.setattr(migration.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(migration.logger, "propagate", False)
    monkeypatch.setattr(migration.logger, "disabled", False)
    startup.run_startup_tasks()
    assert [r.message for r in caplog.records if r.name == migration.logger.name and r.levelno == logging.WARNING] == [
        "users.json / bans.json found, but they are imported only into SQLite. "
        "Start ASM once without DATABASE_URL to import them, then run: asm db copy"
    ]
    assert users.count_users() == 0
    assert all(p.read_text() == "invalid JSON must not be read" for p in paths)


def _slow_bootstrap(created):
    from another_s3_manager import schema
    from another_s3_manager.models import Base

    def hold(*_args, **_kwargs):
        created.set()
        time.sleep(6)

    event.listen(Base.metadata, "after_create", hold)
    schema.ensure_schema()


def test_a_start_waits_for_another_one_that_creates_the_tables(disposable_database, startup):
    """On MySQL the tables are visible before the schema version. That is no damage while the lock is held."""
    from another_s3_manager import schema

    context = multiprocessing.get_context("spawn")
    created = context.Event()
    first = context.Process(target=_slow_bootstrap, args=(created,))
    first.start()
    try:
        assert created.wait(30)
        if disposable_database.dialect.name == "mysql":
            names = inspect(disposable_database).get_table_names()
            assert "app_config" in names and "alembic_version" not in names
        begun = time.monotonic()
        startup.run_startup_tasks()
        assert time.monotonic() - begun > 4
        first.join(20)
        assert first.exitcode == 0
    finally:
        if first.is_alive():
            first.terminate()
            first.join(5)
    with disposable_database.connect() as connection:
        assert schema.schema_state(connection) == database.SCHEMA_HEAD


@pytest.mark.parametrize("case", ["created", "absent", "explicit"])
def test_new_server_sqlite_warning(disposable_database, startup, caplog, monkeypatch, case):
    from another_s3_manager import cli, schema

    path = constants.peek_db_path()
    if case != "absent":
        path.write_bytes(b"untouched")
    monkeypatch.setattr(schema.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(schema.logger, "propagate", False)
    monkeypatch.setattr(schema.logger, "disabled", False)
    if case == "explicit":
        assert cli.main(["db", "migrate"]) == 0
    else:
        startup.run_startup_tasks()
    startup.run_startup_tasks()
    expected = (
        f"DATABASE_URL selects {disposable_database.name}; the SQLite database at {path} is not used. "
        "To move its users, tokens and bans into the new database, stop ASM and run: asm db copy --replace"
    )
    warnings = [r.message for r in caplog.records if r.name == schema.logger.name and r.levelno == logging.WARNING]
    assert warnings == ([expected] if case == "created" else [])
    if case != "absent":
        assert path.read_bytes() == b"untouched"


@pytest.mark.parametrize("kind", ["file", "env", "issuer", "issuer-invalid-config"])
def test_stored_name_limits(startup, monkeypatch, kind, caplog):
    import json
    import os
    from pathlib import Path

    name = "x" * 300
    what = "Role name"
    if kind.startswith("issuer"):
        what = "OIDC_ISSUER"
        name = "https://op.example/" + name
        monkeypatch.setenv("OIDC_ISSUER", name)
        monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
        monkeypatch.setenv("PUBLIC_URL", "https://asm.example")
        if kind == "issuer":
            # HTTPS OIDC needs secure cookies; otherwise config loading fails first.
            monkeypatch.setenv("COOKIE_SECURE", "true")
        else:
            # The env-only issuer check must not depend on a loadable config.json.
            monkeypatch.setenv("COOKIE_SECURE", "false")
            Path(os.environ["S3_FILE_MANAGER_CONFIG"]).write_text("invalid JSON")
    elif kind == "env":
        monkeypatch.setenv("S3_1_NAME", name)
        monkeypatch.setenv("S3_1_USE_IAM", "true")
    else:
        Path(os.environ["S3_FILE_MANAGER_CONFIG"]).write_text(
            json.dumps({"roles": [{"name": name, "type": "default"}]})
        )
    if database.get_engine().dialect.name == "sqlite":
        startup.run_startup_tasks()
        return
    monkeypatch.setattr(startup.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(startup.logger, "propagate", False)
    monkeypatch.setattr(startup.logger, "disabled", False)
    with pytest.raises(SystemExit) as caught:
        startup.run_startup_tasks()
    assert caught.value.code == 1
    message = f"{what} '{name[:40]}…' is {len(name)} characters; on PostgreSQL and MySQL the limit is 255."
    if kind == "file":
        # The database of this test is an upgraded one at head that has recorded no mode yet.
        message = (
            f"The managed configuration file {os.environ['S3_FILE_MANAGER_CONFIG']}: {message}\n"
            "The database schema is already upgraded, so ASM 1.8 does not start on it. To go back to 1.8, stop ASM "
            "and run: asm db downgrade --to c180a001 --yes"
        )
    assert [r.message for r in caplog.records if r.levelno == logging.CRITICAL] == [message]


@pytest.mark.sqlite_only
@pytest.mark.parametrize("schema_state", ["new", "current"])
@pytest.mark.parametrize("cause", ["content", "null", "database"])
async def test_failed_legacy_import_stops_startup(startup, caplog, monkeypatch, cause, schema_state):
    """Serving would offer a seeded default admin instead of the accounts still in users.json.

    Unreadable accounts stop a new database before its schema is created, because the schema
    records where the installation came from. A current schema leaves the refusal to the import.
    """
    from another_s3_manager import migration

    content = '{"users": [{"username": "old", "password_hash": 5}]}'
    if cause == "null":
        content = "null"
    elif cause == "database":

        def fail(*args):
            raise RuntimeError("INSERT ... MARK_HASH")

        monkeypatch.setattr(migration, "adopt_legacy_accounts", fail)
        content = '{"users": [{"username": "old", "password_hash": "MARK_HASH"}]}'
    if schema_state == "current":
        startup._run_alembic_upgrade()
    path = constants.get_users_file()
    path.write_text(content)
    monkeypatch.setattr(startup.logger, "handlers", [caplog.handler])
    monkeypatch.setattr(startup.logger, "propagate", False)
    monkeypatch.setattr(startup.logger, "disabled", False)
    monkeypatch.setattr(startup, "_startup_done", False)
    with pytest.raises(SystemExit) as error:
        async with startup.lifespan(startup.app):
            pytest.fail("the server started serving")
    assert error.value.code == 1
    (critical,) = [r.getMessage() for r in caplog.records if r.levelno == logging.CRITICAL]
    assert "users.json" in critical and "MARK_HASH" not in caplog.text
    assert path.read_text() == content
    if schema_state == "new" and cause != "database":
        assert inspect(database.get_engine()).get_table_names() == []
    else:
        assert users.count_users() == 0
