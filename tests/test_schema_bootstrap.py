"""Each server bootstrap test owns an empty database."""

import re

import pytest
from sqlalchemy import event, inspect, text

from another_s3_manager import database, schema
from another_s3_manager.models import Base


def test_create_and_restart(disposable_database, mocker, caplog):
    engine = disposable_database
    create = mocker.spy(Base.metadata, "create_all")
    stamp = mocker.spy(schema.command, "stamp")
    caplog.set_level("INFO", logger=schema.logger.name)
    schema.ensure_schema()
    schema.ensure_schema()
    create.assert_called_once()
    stamp.assert_called_once()
    messages = [r.getMessage() for r in caplog.records if r.name == schema.logger.name]
    assert messages.count("Schema created at c200a001.") == 1
    target = database.database_target(engine.url).split("://", 1)[1]
    assert len([m for m in messages if m.startswith(f"database: {engine.name} ") and m.endswith(f" at {target}")]) == 2
    assert all("://" not in m for m in messages)
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").all() == [("c200a001",)]
        catalog = inspect(conn)
        assert set(catalog.get_table_names()) == {
            "users",
            "api_tokens",
            "user_roles",
            "bans",
            "user_identities",
            "oidc_login_transactions",
            "oauth_grants",
            "app_config",
            "alembic_version",
        }
        for table, field in (("users", "username"), ("api_tokens", "token_hash")):
            assert any(i["unique"] and i["column_names"] == [field] for i in catalog.get_indexes(table))
        if conn.dialect.name == "postgresql":
            (active,) = [i for i in catalog.get_indexes("api_tokens") if i["name"] == "uq_api_token_user_name_active"]
            assert active["unique"] and active["column_names"] == ["user_id", "name"]
            assert active["dialect_options"]["postgresql_where"].strip("()") == "revoked_at IS NULL"
        else:
            assert (
                conn.exec_driver_sql(
                    "SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'alembic_version'"
                ).scalar_one()
                == "InnoDB"
            )
            rows = conn.exec_driver_sql(
                "SELECT COLUMN_NAME, EXPRESSION FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() "
                "AND TABLE_NAME = 'api_tokens' AND INDEX_NAME = 'uq_api_token_user_name_active' AND NON_UNIQUE = 0 "
                "ORDER BY SEQ_IN_INDEX"
            ).all()
            assert [r[0] for r in rows] == ["user_id", "name", None]
            expression = rows[2][1].lower().replace("`", "")
            assert re.fullmatch(r"if\((?:\(?revoked_at is null\)?|isnull\(revoked_at\)),\s*1,\s*null\)", expression)


_INCOMPLETE_STAMP = (
    "The schema was created incompletely (the schema version table is empty). Drop ASM's tables and start again."
)


@pytest.mark.parametrize(
    "case",
    [
        "empty-users",
        "populated-users",
        "zero",
        "zero-empty-users",
        "zero-populated-users",
        "multiple",
        "missing",
        "unknown",
        "sqlite-revision",
    ],
)
def test_broken_state(disposable_database, case):
    engine = disposable_database
    tables = []
    with engine.begin() as conn:
        if case.endswith("-users"):
            conn.exec_driver_sql("CREATE TABLE users (foreign_column INTEGER)")
            tables.append("users")
            if case.endswith("populated-users"):
                conn.exec_driver_sql("INSERT INTO users VALUES (1)")
        if case.endswith("-users") and not case.startswith("zero"):
            expected = "The database has tables with ASM's names (users) but no ASM schema version. "
            if case == "populated-users":
                expected += "Some hold data: point DATABASE_URL at an empty database or restore a complete ASM backup."
            else:
                expected += "They are all empty: drop them and start again."
        else:
            conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
            tables.append("alembic_version")
            revisions = {
                "zero": [],
                "zero-empty-users": [],
                "zero-populated-users": [],
                "multiple": ["a", "b"],
                "missing": ["c200a001"],
                "unknown": ["future"],
                "sqlite-revision": ["35173f08b83b"],
            }[case]
            for rev in revisions:
                conn.execute(text("INSERT INTO alembic_version VALUES (:rev)"), {"rev": rev})
            if case in {"zero", "zero-empty-users"}:
                # An interrupted MySQL stamp: an empty version table and no data anywhere.
                expected = _INCOMPLETE_STAMP
            elif len(revisions) != 1:
                expected = f"The schema version table has {len(revisions)} rows; ASM needs exactly one. Restore a complete ASM backup."
            elif case == "missing":
                expected = "The database is marked as revision c200a001 but the table api_tokens is missing. Restore a complete ASM backup."
            else:
                expected = (
                    f"The database schema is at revision {revisions[0]}, which this ASM version does not know. "
                    "A newer ASM created it: run that version or restore a backup."
                )
    with pytest.raises(schema.DatabaseStartupError) as caught:
        schema.ensure_schema()
    assert str(caught.value) == expected
    assert sorted(inspect(engine).get_table_names()) == sorted(tables)


@pytest.mark.sqlite_only
@pytest.mark.parametrize("populated", [False, True], ids=["empty", "populated"])
def test_empty_version_table_advice(populated):
    """The advice for an empty version table depends only on whether ASM tables hold data."""
    from sqlalchemy import create_engine

    engine = create_engine("sqlite://")
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE users (foreign_column INTEGER)")
            conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
            if populated:
                conn.exec_driver_sql("INSERT INTO users VALUES (1)")
            with pytest.raises(schema.DatabaseStartupError) as caught:
                schema.schema_state(conn)
        if populated:
            assert str(caught.value) == (
                "The schema version table has 0 rows; ASM needs exactly one. Restore a complete ASM backup."
            )
        else:
            assert str(caught.value) == _INCOMPLETE_STAMP
    finally:
        engine.dispose()


@pytest.mark.parametrize("table", sorted(Base.metadata.tables))
def test_interrupted_ddl_is_never_stamped(disposable_database, table):
    from sqlalchemy.schema import CreateTable

    engine = disposable_database

    def interrupt(conn, cursor, statement, params, context, many):
        ddl = getattr(getattr(context, "compiled", None), "statement", None)
        if isinstance(ddl, CreateTable) and ddl.element.name == table:
            raise RuntimeError("interrupted before indexes")

    event.listen(database.Engine, "after_cursor_execute", interrupt)
    try:
        with pytest.raises(schema.DatabaseStartupError, match="RuntimeError"):
            schema.ensure_schema()
    finally:
        event.remove(database.Engine, "after_cursor_execute", interrupt)
    names = inspect(engine).get_table_names()
    if engine.dialect.name == "mysql":
        assert table in names and "alembic_version" not in names
        with pytest.raises(schema.DatabaseStartupError, match="They are all empty: drop them and start again"):
            schema.ensure_schema()
    else:
        assert not names
        schema.ensure_schema()


@pytest.mark.parametrize(
    "damage", ["foreign-key", "delete-action", "unique", "nullable", "length", "active", "inverted"]
)
def test_verify_before_stamp(disposable_database, monkeypatch, damage):
    engine = disposable_database
    mysql = engine.dialect.name == "mysql"
    verify = schema._verify_schema

    def damage_catalog(conn):
        if damage in {"foreign-key", "delete-action"}:
            (fk,) = inspect(conn).get_foreign_keys("api_tokens")
            key = conn.dialect.identifier_preparer.quote(fk["name"])
            action = "DROP FOREIGN KEY" if mysql else "DROP CONSTRAINT"
            conn.exec_driver_sql(f"ALTER TABLE api_tokens {action} {key}")
            if damage == "delete-action":
                conn.exec_driver_sql(
                    "ALTER TABLE api_tokens ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT"
                )
        elif damage in {"unique", "active", "inverted"}:
            index = "ix_users_username" if damage == "unique" else "uq_api_token_user_name_active"
            table = "users" if damage == "unique" else "api_tokens"
            conn.exec_driver_sql(f"DROP INDEX {index}" + (f" ON {table}" if mysql else ""))
            if damage == "unique":
                conn.exec_driver_sql(f"CREATE INDEX {index} ON users (username)")
            elif damage == "inverted":
                parts = (
                    "(user_id, name, (IF(revoked_at IS NOT NULL, 1, NULL)))"
                    if mysql
                    else "(user_id, name) WHERE revoked_at IS NOT NULL"
                )
                conn.exec_driver_sql(f"CREATE UNIQUE INDEX {index} ON api_tokens {parts}")
            else:
                conn.exec_driver_sql(f"CREATE UNIQUE INDEX {index} ON api_tokens (user_id, name)")
        elif damage == "nullable":
            conn.exec_driver_sql(
                "ALTER TABLE users "
                + ("MODIFY theme VARCHAR(16) NULL" if mysql else "ALTER COLUMN theme DROP NOT NULL")
            )
        else:
            conn.exec_driver_sql(
                "ALTER TABLE users "
                + ("MODIFY theme VARCHAR(10) NOT NULL" if mysql else "ALTER COLUMN theme TYPE VARCHAR(10)")
            )
        verify(conn)

    monkeypatch.setattr(schema, "_verify_schema", damage_catalog)
    with pytest.raises(schema.DatabaseStartupError, match="The schema was created incompletely"):
        schema.ensure_schema()
    assert "alembic_version" not in inspect(engine).get_table_names()


def test_standalone_alembic_refuses_historical_chain(disposable_database):
    from alembic import command
    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option("script_location", "migrations")
    with pytest.raises(RuntimeError, match="SQLite-only"):
        command.upgrade(cfg, "head")
    assert not inspect(disposable_database).get_table_names()
