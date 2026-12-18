"""Inspect and migrate the database for startup and the console."""

import logging
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, quote_plus

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import URL, Connection, UniqueConstraint, inspect, text

from another_s3_manager import constants, database
from another_s3_manager.models import Base

logger = logging.getLogger(__name__)
_MIGRATION_KEY = 0x41534D5F534348
_TABLES = frozenset(Base.metadata.tables)
_COUNT_ORDER = (
    "users",
    "user_roles",
    "api_tokens",
    "bans",
    "user_identities",
    "oidc_login_transactions",
    "oauth_grants",
)
_NEEDS_MIGRATION = (
    "The database schema is not up to date and ASM_DB_MIGRATE_ON_START is false. Stop ASM and run: asm db migrate"
)


@dataclass(frozen=True)
class DatabaseStatus:
    target: str
    revision: str | None
    counts: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class Downgrade:
    previous: str
    target: str
    dropped: tuple[str, ...]


class DatabaseStartupError(RuntimeError):
    """Safe diagnostic for the startup and console adapters."""

    def __init__(self, message: str, *, cli_message: str | None = None):
        super().__init__(message)
        self.cli_message = cli_message or message


def _migrate_on_start() -> bool:
    value = os.getenv("ASM_DB_MIGRATE_ON_START", "true")
    if value not in ("true", "false"):
        raise DatabaseStartupError("ASM_DB_MIGRATE_ON_START must be true or false.")
    return value == "true"


def check_startup_database() -> None:
    """Reject unsupported targets before Access initializes its engine."""
    _migrate_on_start()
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


def _require_innodb(query, tables: set | frozenset) -> None:
    engines = dict(query("SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()"))
    for name in sorted(tables):
        engine = engines.get(name)
        if engine != "InnoDB":
            raise DatabaseStartupError(
                f"The table {name} uses the storage engine {engine}. ASM needs InnoDB for every table."
            )


def schema_state(connection: Connection) -> str | None:
    """Return the revision or None for a fresh database. Never repair remnants."""
    names = set(inspect(connection).get_table_names())
    return _classify(connection.dialect.name, names, lambda sql: connection.exec_driver_sql(sql).all())


def _classify(backend: str, names: set[str], query) -> str | None:
    found = sorted(_TABLES & names)

    def any_data() -> bool:
        # Only model table names enter SQL. A foreign table may lack every modeled column.
        return any(query(f"SELECT 1 FROM {table} LIMIT 1") for table in found)

    if "alembic_version" not in names:
        if not found:
            return None
        advice = (
            "Some hold data: point DATABASE_URL at an empty database or restore a complete ASM backup."
            if any_data()
            else "They are all empty: drop them and start again."
        )
        raise DatabaseStartupError(
            f"The database has tables with ASM's names ({', '.join(found)}) but no ASM schema version. {advice}"
        )
    rows = query("SELECT version_num FROM alembic_version")
    if len(rows) != 1:
        message = (
            f"The schema version table has {len(rows)} rows; ASM needs exactly one. Restore a complete ASM backup."
        )
        # Preserve startup's recovery advice for an interrupted stamp with no data.
        # Both CLI commands report the exact row count even in this case.
        if not rows and not any_data():
            raise DatabaseStartupError(
                "The schema was created incompletely (the schema version table is empty). "
                "Drop ASM's tables and start again.",
                cli_message=message,
            )
        raise DatabaseStartupError(message)
    revision = rows[0][0]
    expected = _TABLES
    if revision != database.SCHEMA_HEAD:
        # A known older revision is upgraded by the caller. Server databases start at
        # SERVER_BASELINE: the revisions before it are SQLite-only and never apply there.
        if revision not in _upgradable_revisions(backend):
            raise DatabaseStartupError(
                f"The database schema is at revision {revision}, which this ASM version does not know. "
                "A newer ASM created it: run that version or restore a backup."
            )
        expected = _tables_at(revision)
        if expected is None:
            # SQLite history before SERVER_BASELINE: Alembic's upgrade is the check.
            return revision
    missing = expected - names
    if missing:
        raise DatabaseStartupError(
            f"The database is marked as revision {revision} but the table {min(missing)} is missing. "
            "Restore a complete ASM backup."
        )
    if backend == "mysql":
        _require_innodb(query, expected | {"alembic_version"})
    return revision


# Tables each revision from SERVER_BASELINE on adds; a damaged older database is refused
# with the backup advice before any upgrade touches it.
_TABLES_ADDED_BY = {"c180a001": frozenset({"oauth_grants"})}


def _tables_at(revision: str) -> frozenset[str] | None:
    """The model tables a database at `revision` must hold, or None below SERVER_BASELINE."""
    scripts = _scripts()
    server_range = {s.revision for s in scripts.iterate_revisions("heads", database.SERVER_BASELINE, inclusive=True)}
    if revision not in server_range:
        return None
    later = (s.revision for s in scripts.iterate_revisions("heads", revision))
    return _TABLES - frozenset().union(*(_TABLES_ADDED_BY.get(r, frozenset()) for r in later))


def _scripts() -> ScriptDirectory:
    return ScriptDirectory.from_config(_alembic_config())


def _upgradable_revisions(backend: str) -> frozenset[str]:
    """Revisions older than head that this image can upgrade on the backend."""
    scripts = _scripts()
    if backend == "sqlite":
        known = {script.revision for script in scripts.walk_revisions()}
    else:
        known = {
            script.revision for script in scripts.iterate_revisions("heads", database.SERVER_BASELINE, inclusive=True)
        }
    return frozenset(known - {database.SCHEMA_HEAD})


def downgrade_targets() -> tuple[str, ...]:
    """Revisions `asm db downgrade --to` accepts, newest first: the published server range below head.

    Every engine shares the range. Older SQLite revisions predate the 1.3.1 security
    fields; going back that far is a development task for plain Alembic.
    """
    revisions = [
        script.revision for script in _scripts().iterate_revisions("heads", database.SERVER_BASELINE, inclusive=True)
    ]
    return tuple(revision for revision in revisions if revision != database.SCHEMA_HEAD)


_TABLE_QUERIES = {
    "sqlite": "SELECT name FROM sqlite_master WHERE type = 'table'",
    "postgresql": "SELECT relname FROM pg_catalog.pg_class WHERE relkind IN ('r', 'p') AND pg_catalog.pg_table_is_visible(oid) AND relpersistence <> 't'",
    "mysql": "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'",
}


def _read_status(cursor, backend: str, target: str, *, count: bool = True) -> DatabaseStatus:
    def query(sql):
        cursor.execute(sql)
        return cursor.fetchall()

    if cursor is None:
        return DatabaseStatus(target, None)
    names = {row[0] for row in query(_TABLE_QUERIES[backend])}
    revision = _classify(backend, names, query)
    counts = ()
    if count and revision == database.SCHEMA_HEAD:
        counts = tuple((table, query(f"SELECT COUNT(*) FROM {table}")[0][0]) for table in _COUNT_ORDER)
    return DatabaseStatus(target, revision, counts)


def _sqlite_status(path: str, *, count: bool) -> DatabaseStatus:
    with database.sqlite_reader(Path(path)) as cursor:
        return _read_status(cursor, "sqlite", f"sqlite at {path}", count=count)


def database_status(*, url: URL | None = None) -> DatabaseStatus:
    """Inspect one resolved destination without starting the application or migrating."""
    try:
        url = url or database.resolve_database_url(read_only=True)
        backend = url.get_backend_name()
        if backend == "sqlite":
            return _sqlite_status(url.database, count=True)
        target = database.database_target(url).split("://", 1)[1]
        with database.server_reader(url) as (cursor, version):
            return _read_status(cursor, backend, f"{backend} {version} at {target}")
    except DatabaseStartupError:
        raise
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None
    except Exception as error:
        raise DatabaseStartupError(f"Database inspection failed ({type(error).__name__}).") from None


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
    if connection.dialect.name == "mysql":
        _require_innodb(lambda sql: connection.exec_driver_sql(sql).all(), _TABLES)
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


def _ensure_server(connection: Connection, cfg: Config, lock_timeout: int, migrate: bool) -> str | None:
    _migration_lock(connection, lock_timeout)
    with connection.begin():
        previous = schema_state(connection)
        if previous is None:
            if not migrate:
                raise DatabaseStartupError(_NEEDS_MIGRATION)
            Base.metadata.create_all(connection, checkfirst=False)
            _verify_schema(connection)
            cfg.attributes["verified_server_schema"] = True
            command.stamp(cfg, database.SCHEMA_HEAD)
            if schema_state(connection) != database.SCHEMA_HEAD:
                _incomplete("alembic_version")
        elif previous != database.SCHEMA_HEAD:
            if not migrate:
                raise DatabaseStartupError(_NEEDS_MIGRATION)
            # Under the migration lock and in this connection's transaction. On MySQL
            # each DDL statement commits on its own; the lock still excludes other ASM.
            cfg.attributes["server_upgrade"] = True
            command.upgrade(cfg, "head")
            _verify_schema(connection)
            if schema_state(connection) != database.SCHEMA_HEAD:
                _incomplete("alembic_version")
    if previous is None:
        logger.info("Schema created at %s.", database.SCHEMA_HEAD)
    elif previous != database.SCHEMA_HEAD:
        logger.info("Schema upgraded from %s to %s.", previous, database.SCHEMA_HEAD)
    version = ".".join(map(str, connection.dialect.server_version_info))
    target = database.database_target(connection.engine.url).split("://", 1)[1]
    logger.info("database: %s %s at %s", connection.dialect.name, version, target)
    return previous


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


def _alembic_config() -> Config:
    """Build the shared configuration for upgrades and SQLite revision lookup.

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
    return cfg


def ensure_schema(*, lock_timeout: int = 60, explicit: bool = False, url: URL | None = None) -> str | None:
    """Check or migrate the schema and return its previous revision (None for a new database)."""
    migrate = explicit or _migrate_on_start()
    # Copy pins its destination and must never display a driver exception's text.
    pinned_target = url is not None
    try:
        url = url or database.startup_url(read_only=not migrate)
        if not migrate and url.get_backend_name() == "sqlite":
            status = _sqlite_status(url.database, count=False)
            if status.revision != database.SCHEMA_HEAD:
                raise DatabaseStartupError(_NEEDS_MIGRATION)
            logger.info("database: %s", status.target)
            return status.revision
        cfg = _alembic_config()
        connection = database.migration_connection(url=url)
    except DatabaseStartupError:
        raise
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None
    except Exception as error:
        raise DatabaseStartupError(f"Database schema operation failed ({type(error).__name__}).") from None
    with connection:
        cfg.attributes["connection"] = connection
        try:
            if connection.dialect.name == "sqlite":
                previous = schema_state(connection)
                # End reflection's autobegin before Alembic changes foreign_keys.
                connection.rollback()
                command.upgrade(cfg, "head")
                logger.info("database: sqlite at %s", connection.engine.url.database)
                return previous
            previous = _ensure_server(connection, cfg, lock_timeout, migrate)
            if previous is None and not explicit:
                path = constants.peek_db_path()
                if path.is_file():
                    logger.warning(
                        "DATABASE_URL selects %s; the SQLite database at %s is not used. "
                        "To move its users, tokens and bans into the new database, stop ASM and run: asm db copy --replace",
                        connection.dialect.name,
                        path,
                    )
            return previous
        except DatabaseStartupError:
            raise
        except Exception as error:
            if pinned_target:
                raise DatabaseStartupError(f"Database schema operation failed ({type(error).__name__}).") from None
            raise DatabaseStartupError(_schema_diagnostic(connection, error)) from None


_NOTHING_TO_DOWNGRADE = "The database is not initialised; there is nothing to downgrade."


def downgrade_schema(target: str, *, lock_timeout: int = 60) -> Downgrade | None:
    """Downgrade a stopped ASM's schema to an older published revision.

    Returns None when the database is already at the target. Refuses a fresh
    database and a database older than the target. The lock excludes a concurrent
    startup migration, not a running server: ASM must be stopped (docs/database.md).
    """
    if target not in downgrade_targets():
        raise DatabaseStartupError(f"Cannot downgrade to {target}: choose one of {', '.join(downgrade_targets())}.")
    try:
        url = database.startup_url(read_only=False)
        # Connecting would create a missing SQLite file: refuse before that.
        if url.get_backend_name() == "sqlite" and not (url.database and Path(url.database).is_file()):
            raise DatabaseStartupError(_NOTHING_TO_DOWNGRADE)
        cfg = _alembic_config()
        connection = database.migration_connection(url=url)
    except DatabaseStartupError:
        raise
    except database.DatabaseError as error:
        raise DatabaseStartupError(str(error)) from None
    except Exception as error:
        raise DatabaseStartupError(f"Database schema operation failed ({type(error).__name__}).") from None
    with connection:
        cfg.attributes["connection"] = connection
        try:
            if connection.dialect.name == "sqlite":
                result = _downgrade(connection, cfg, target)
            else:
                _migration_lock(connection, lock_timeout)
                cfg.attributes["server_upgrade"] = True
                with connection.begin():
                    result = _downgrade(connection, cfg, target)
        except DatabaseStartupError:
            raise
        except Exception as error:
            raise DatabaseStartupError(_schema_diagnostic(connection, error)) from None
        if result is not None:
            logger.info("Schema downgraded from %s to %s.", result.previous, target)
        return result


def _downgrade(connection: Connection, cfg: Config, target: str) -> Downgrade | None:
    previous = schema_state(connection)
    if previous is None:
        raise DatabaseStartupError(_NOTHING_TO_DOWNGRADE)
    if previous == target:
        return None
    if target not in {script.revision for script in _scripts().iterate_revisions(previous, "base")}:
        raise DatabaseStartupError(f"The database schema is at {previous}, which is older than {target}.")
    before = set(inspect(connection).get_table_names())
    if connection.dialect.name == "sqlite":
        # End reflection's autobegin before Alembic changes foreign_keys.
        connection.rollback()
    command.downgrade(cfg, target)
    after = set(inspect(connection).get_table_names())
    if schema_state(connection) != target:
        _incomplete("alembic_version")
    return Downgrade(previous, target, tuple(sorted(before - after)))
