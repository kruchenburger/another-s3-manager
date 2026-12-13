"""Run the schema upgrade before application startup."""

import logging
import re
import time
from pathlib import Path
from urllib.parse import quote, quote_plus

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, UniqueConstraint, inspect, select, text

from another_s3_manager import database
from another_s3_manager.models import Base

logger = logging.getLogger(__name__)
_MIGRATION_KEY = 0x41534D5F534348
_TABLES = frozenset(Base.metadata.tables)


class DatabaseStartupError(RuntimeError):
    """Safe diagnostic for the startup adapter."""


def check_startup_database() -> None:
    """Reject unsupported targets before Access initializes its engine."""
    try:
        database.get_engine(for_startup=True)
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None


def _migration_lock(connection: Connection, timeout: int) -> None:
    """Take the session lock before the schema transaction and leave no transaction open.

    Session locks survive COMMIT and live until NullPool closes the physical
    connection. Committing after every attempt keeps a waiting process out of
    "idle in transaction", so a server idle_in_transaction_session_timeout
    shorter than the wait cannot kill it.
    """
    if connection.dialect.name == "mysql":
        result = connection.scalar(text("SELECT GET_LOCK('asm_schema_migration', :timeout)"), {"timeout": timeout})
        connection.commit()
        if result == 1:
            connection.exec_driver_sql("SET SESSION lock_wait_timeout = 60")
            connection.exec_driver_sql("SET SESSION default_storage_engine = InnoDB")
            connection.commit()
            return
    else:
        deadline = time.monotonic() + timeout
        while True:
            acquired = connection.scalar(text("SELECT pg_try_advisory_lock(:key)"), {"key": _MIGRATION_KEY})
            connection.commit()
            if acquired:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(1, remaining))
    raise DatabaseStartupError(f"Another ASM process is still migrating the database after {timeout} s.")


def _require_innodb(connection: Connection, tables: set | frozenset) -> None:
    if connection.dialect.name != "mysql":
        return
    engines = dict(
        connection.exec_driver_sql(
            "SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()"
        ).all()
    )
    for name in sorted(tables):
        engine = engines.get(name)
        if engine != "InnoDB":
            raise DatabaseStartupError(
                f"The table {name} uses the storage engine {engine}. ASM needs InnoDB for every table."
            )


def _any_data(connection: Connection, tables: list[str]) -> bool:
    # A foreign table may not have any of the modeled columns.
    return any(connection.scalar(select(1).select_from(Base.metadata.tables[t]).limit(1)) for t in tables)


def schema_state(connection: Connection) -> str | None:
    """Return the server revision or None for a fresh database. Never repair remnants."""
    names = set(inspect(connection).get_table_names())
    if "alembic_version" not in names:
        found = sorted(_TABLES & names)
        if not found:
            return None
        has_data = _any_data(connection, found)
        advice = (
            "Some hold data: point DATABASE_URL at an empty database or restore a complete ASM backup."
            if has_data
            else "They are all empty: drop them and start again."
        )
        raise DatabaseStartupError(
            f"The database has tables with ASM's names ({', '.join(found)}) but no ASM schema version. {advice}"
        )
    rows = connection.exec_driver_sql("SELECT version_num FROM alembic_version").all()
    # MySQL commits each DDL statement, so a bootstrap interrupted inside the
    # stamp leaves an empty version table. With no data anywhere, a fresh start loses nothing.
    if not rows and not _any_data(connection, sorted(_TABLES & names)):
        raise DatabaseStartupError(
            "The schema was created incompletely (the schema version table is empty). "
            "Drop ASM's tables and start again."
        )
    if len(rows) != 1:
        raise DatabaseStartupError(
            f"The schema version table has {len(rows)} rows; ASM needs exactly one. Restore a complete ASM backup."
        )
    revision = rows[0][0]
    # All earlier revisions are SQLite-only. There is no older server baseline.
    if revision != database.SCHEMA_HEAD:
        raise DatabaseStartupError(
            f"The database schema is at revision {revision}, which this ASM version does not know. "
            "A newer ASM created it: run that version or restore a backup."
        )
    missing = _TABLES - names
    if missing:
        raise DatabaseStartupError(
            f"The database is marked as revision {revision} but the table {min(missing)} is missing. "
            "Restore a complete ASM backup."
        )
    _require_innodb(connection, _TABLES | {"alembic_version"})
    return revision


def _incomplete(obj: str) -> None:
    raise DatabaseStartupError(
        f"The schema was created incompletely ({obj} is missing or differs). Drop ASM's tables and start again."
    )


def _mysql_unique(connection: Connection, table: str) -> set:
    # SHOW CREATE TABLE reflection can omit functional key parts. Read each
    # part in index order, including its expression, directly from the catalog.
    rows = connection.execute(
        text(
            "SELECT INDEX_NAME, COLUMN_NAME, EXPRESSION, SUB_PART FROM information_schema.STATISTICS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :name AND NON_UNIQUE = 0 "
            "AND INDEX_NAME <> 'PRIMARY' ORDER BY INDEX_NAME, SEQ_IN_INDEX"
        ),
        {"name": table},
    )
    indexes = {}
    for name, column, expression, prefix in rows:
        if prefix is not None:
            _incomplete(f"{table} unique keys")
        if expression is not None:
            normalized = re.sub(r"[\s`()]", "", expression.lower())
            if table != "api_tokens" or normalized not in {"ifrevoked_atisnull,1,null", "ifisnullrevoked_at,1,null"}:
                _incomplete(f"{table} unique expression")
            column = "<active>"
        indexes.setdefault(name, []).append(column)
    return {frozenset(parts) for parts in indexes.values()}


def _postgres_unique(inspector, table: str) -> set:
    unique = {frozenset(u["column_names"]) for u in inspector.get_unique_constraints(table)}
    for index in inspector.get_indexes(table):
        if not index["unique"]:
            continue
        columns = set(index["column_names"])
        predicate = index.get("dialect_options", {}).get("postgresql_where")
        if predicate is not None:
            if table != "api_tokens" or re.sub(r'[\s"()]', "", predicate.lower()) != "revoked_atisnull":
                _incomplete(f"{table} unique predicate")
            columns.add("<active>")
        unique.add(frozenset(columns))
    return unique


def _verify_schema(connection: Connection) -> None:
    inspector = inspect(connection)
    missing = _TABLES - set(inspector.get_table_names())
    if missing:
        _incomplete(min(missing))
    _require_innodb(connection, _TABLES)
    for table in Base.metadata.sorted_tables:
        name = table.name
        actual = {c["name"]: (c["nullable"], getattr(c["type"], "length", None)) for c in inspector.get_columns(name)}
        expected = {c.name: (c.nullable, getattr(c.type, "length", None)) for c in table.columns}
        if actual != expected:
            _incomplete(f"{name} columns")
        if inspector.get_pk_constraint(name)["constrained_columns"] != list(table.primary_key.columns.keys()):
            _incomplete(f"{name} primary key")
        foreign = {
            (
                tuple(fk["constrained_columns"]),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk["options"].get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(name)
        }
        if foreign != {
            (tuple(fk.column_keys), fk.referred_table.name, tuple(e.column.name for e in fk.elements), fk.ondelete)
            for fk in table.foreign_key_constraints
        }:
            _incomplete(f"{name} foreign keys")
        unique = {frozenset(c.columns.keys()) for c in table.constraints if isinstance(c, UniqueConstraint)}
        for index in table.indexes:
            if index.unique:
                columns = set(index.columns.keys())
                if index.name == "uq_api_token_user_name_active":
                    columns.add("<active>")
                unique.add(frozenset(columns))
        observed = (
            _mysql_unique(connection, name) if connection.dialect.name == "mysql" else _postgres_unique(inspector, name)
        )
        if observed != unique:
            _incomplete(f"{name} unique keys")


def _ensure_server(connection: Connection, cfg: Config, lock_timeout: int) -> None:
    _migration_lock(connection, lock_timeout)
    with connection.begin():
        created = schema_state(connection) is None
        if created:
            Base.metadata.create_all(connection, checkfirst=False)
            _verify_schema(connection)
            cfg.attributes["verified_server_schema"] = True
            command.stamp(cfg, database.SCHEMA_HEAD)
            if schema_state(connection) != database.SCHEMA_HEAD:
                _incomplete("alembic_version")
    if created:
        logger.info("Schema created at %s.", database.SCHEMA_HEAD)
    version = ".".join(map(str, connection.dialect.server_version_info))
    target = database.database_target(connection.engine.url).split("://", 1)[1]
    logger.info("database: %s %s at %s", connection.dialect.name, version, target)


def _schema_diagnostic(connection: Connection, error: Exception) -> str:
    # Use the driver's diagnostic alone, without SQLAlchemy statement parameters.
    cause = getattr(error, "orig", None) or error
    message = re.sub(r"(?i)(?:postgres(?:ql)?|mysql)(?:\+[\w.-]+)?://\S+", "[redacted]", str(cause))
    password = connection.engine.url.password
    if password:
        variants = {password, quote(password, safe=""), quote_plus(password)}
        for secret in sorted(variants, key=len, reverse=True):
            message = re.sub(re.escape(secret), "[redacted]", message, flags=re.IGNORECASE)
    return f"Database schema operation failed ({type(cause).__name__}): {' '.join(message.split())}"


def ensure_schema(*, lock_timeout: int = 60) -> None:
    """Upgrade SQLite or bootstrap the server under its session lock.

    Looks for alembic.ini and migrations/ in the current working directory.
    Local dev: run from repo root, both are present.
    Docker: WORKDIR /app, Dockerfile copies migrations/ + alembic.ini to /app.
    """
    cwd = Path.cwd()
    alembic_cfg_path = cwd / "alembic.ini"
    if not alembic_cfg_path.exists():
        # Fallback for environments where cwd isn't repo root: try resolving from __file__
        repo_root = Path(__file__).resolve().parent.parent.parent
        alembic_cfg_path = repo_root / "alembic.ini"
        cwd = repo_root
    cfg = Config(str(alembic_cfg_path))
    # Cache the real [alembic] section (including prepend_sys_path) before
    # clearing config_file_name. Otherwise Alembic caches an empty parser.
    _ = cfg.file_config
    cfg.set_main_option("script_location", str(cwd / "migrations"))
    # Skip env.py's fileConfig at startup. Its default disable_existing_loggers
    # would silence the application and uvicorn and replace the root handlers.
    cfg.config_file_name = None
    try:
        connection = database.migration_connection()
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None
    with connection:
        cfg.attributes["connection"] = connection
        if connection.dialect.name == "sqlite":
            command.upgrade(cfg, "head")
            logger.info("database: sqlite at %s", connection.engine.url.database)
            return
        try:
            _ensure_server(connection, cfg, lock_timeout)
        except DatabaseStartupError:
            raise
        except Exception as error:
            raise DatabaseStartupError(_schema_diagnostic(connection, error)) from None
