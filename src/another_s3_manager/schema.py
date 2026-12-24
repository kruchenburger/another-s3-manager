"""Inspect and migrate the database for startup and the console."""

import logging
import os
import re
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote, quote_plus

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import URL, CheckConstraint, Connection, UniqueConstraint, inspect, text

from another_s3_manager import constants, control_record, database
from another_s3_manager.models import AppConfig, Base

logger = logging.getLogger(__name__)
_MIGRATION_KEY = 0x41534D5F534348
_TABLES = frozenset(Base.metadata.tables)
_APP_CONFIG = AppConfig.__table__
# The revision that adds app_config.
_APP_CONFIG_REVISION = "c200a001"
# The revision that adds oauth_grants.
_GRANTS_REVISION = "c180a001"
_COUNT_ORDER = (
    "users",
    "user_roles",
    "api_tokens",
    "bans",
    "user_identities",
    "oidc_login_transactions",
    "oauth_grants",
)
_UPGRADE_IS_OFF = "ASM_DB_MIGRATE_ON_START is false. Stop ASM and run: asm db migrate"
_NEEDS_MIGRATION = f"The database schema is not up to date and {_UPGRADE_IS_OFF}"
_NO_CONTROL = "The table app_config has no control record. Restore a complete ASM backup."
_CONFIGURATION_NOT_EXPORTED = (
    "The database holds configuration, which the older release cannot read. Export it with asm config "
    "prepare-rollback, then run the downgrade again with --config-file."
)
_UNFINISHED_CONFIGURATION = (
    "Configuration downgrade is incomplete. Keep ASM stopped and rerun the downgrade command with the same "
    "configuration file."
)
_UNFINISHED_UPGRADE = (
    "A schema upgrade was started and did not finish. Finish it with asm db migrate, then run the downgrade again."
)
_FOREIGN_APP_CONFIG = (
    "The database has a table app_config that this ASM version cannot use. If another application created it, "
    "give ASM a database of its own. Otherwise restore a complete ASM backup."
)


# Receives what the database records, or will record, about the configuration. Raises to keep the schema as it is.
type Preflight = Callable[[control_record.ControlRecord], None]


@dataclass(frozen=True)
class StoredConfiguration:
    """Which configuration a database holds, for a person to recognize it."""

    mode: str
    generation: int

    def __str__(self) -> str:
        return f"{self.mode} mode, generation {self.generation}"


@dataclass(frozen=True)
class DatabaseStatus:
    target: str
    revision: str | None
    counts: tuple[tuple[str, int], ...] = ()
    configuration: StoredConfiguration | None = None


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


def _unfinished_downgrade(target: str) -> str:
    return (
        f"A schema downgrade to {target} was started and did not finish. Keep every ASM version stopped "
        f"and finish it with: asm db downgrade --to {target} --yes"
    )


def _unfinished(state: control_record.AppConfigState) -> str:
    """How to finish the marked downgrade; stored configuration needs its exported file again."""
    return _unfinished_downgrade(state.control.downgrade_target) if state.uninitialized else _UNFINISHED_CONFIGURATION


def _migrate_on_start() -> bool:
    value = os.getenv("ASM_DB_MIGRATE_ON_START", "true")
    if value not in ("true", "false"):
        raise DatabaseStartupError("ASM_DB_MIGRATE_ON_START must be true or false.")
    return value == "true"


def require_current(status: DatabaseStatus) -> None:
    """For a command that uses the current schema and never upgrades it: refuse an older one."""
    if status.revision == database.SCHEMA_HEAD:
        return
    if _migrate_on_start():
        advice = (
            ". ASM upgrades it when it starts, so it may still be starting: asm config status --wait waits "
            "for it. If ASM is not running, start it; if it stops, its log says why."
        )
    else:
        advice = f" and {_UPGRADE_IS_OFF}"
    raise DatabaseStartupError(f"The database schema is at {status.revision}{advice}")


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

    def has_data(table: str) -> bool:
        # Only model table names enter SQL. A foreign table may lack every modeled column.
        if table == _APP_CONFIG.name:
            # An interrupted first start can leave the schema's own bookkeeping row behind.
            rows = query(f"SELECT * FROM {table} LIMIT 2")
            return bool(rows) and not (len(rows) == 1 and _is_bootstrap_row(rows[0]))
        return bool(query(f"SELECT 1 FROM {table} LIMIT 1"))

    def any_data() -> bool:
        return any(has_data(table) for table in found)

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
    if missing and _dropped_by_downgrade(revision, missing, names, query):
        # Recoverable, but only by the downgrade: every other command refuses the mark.
        expected -= missing
    elif missing:
        raise DatabaseStartupError(
            f"The database is marked as revision {revision} but the table {min(missing)} is missing. "
            "Restore a complete ASM backup."
        )
    if backend == "mysql":
        _require_innodb(query, expected | {"alembic_version"})
    return revision


# Tables each revision from SERVER_BASELINE on adds; a damaged older database is refused
# with the backup advice before any upgrade touches it.
_TABLES_ADDED_BY = {
    _GRANTS_REVISION: frozenset({"oauth_grants"}),
    _APP_CONFIG_REVISION: frozenset({_APP_CONFIG.name}),
}


def _dropped_by_downgrade(revision: str, missing: Collection[str], names: set[str], query) -> bool:
    """Whether a marked downgrade dropped `missing` itself and stopped before its revision moved (MySQL).

    Only the exact mark proves it: any other missing table is damage.
    """
    if revision != _GRANTS_REVISION or missing != _TABLES_ADDED_BY[revision] or _APP_CONFIG.name not in names:
        return False
    try:
        control = app_config_state(query).control
    except DatabaseStartupError:
        return False
    return control is not None and control.downgrade_target == database.SERVER_BASELINE


def _is_bootstrap_row(row) -> bool:
    """Whether a raw row is the control record of a schema nobody has used yet."""
    values = dict(zip(_APP_CONFIG.columns.keys(), row))
    try:
        return values.get("id") == 0 and control_record.parse(values.get("control")).mode == "uninitialized"
    except control_record.ControlInvalid:
        return False


def app_config_state(query) -> control_record.AppConfigState:
    """Read app_config at any revision that has it, or refuse a table ASM did not write."""
    try:
        return control_record.read_state(query)
    except Exception:
        # A foreign table fails as a missing column, a damaged row as ControlInvalid.
        raise DatabaseStartupError(_FOREIGN_APP_CONFIG) from None


def require_control(state: control_record.AppConfigState) -> None:
    if state.control is None:
        raise DatabaseStartupError(_NO_CONTROL)


def stored_configuration(query, state: control_record.AppConfigState) -> StoredConfiguration | None:
    """What a confirmation names before it deletes the configuration; None when there is none."""
    if state.control is None or state.uninitialized:
        return None
    return StoredConfiguration(state.control.mode, query("SELECT generation FROM app_config WHERE id = 0")[0][0])


def _check_app_config(query, revision: str) -> control_record.AppConfigState:
    """Refuse to serve or migrate a database whose app_config is unfinished, damaged or foreign.

    Below its own revision the table is the leftover of an interrupted step: an upgrade
    (no control record yet, or a recorded one to keep) or a downgrade (marked).
    """
    state = app_config_state(query)
    if state.downgrading:
        raise DatabaseStartupError(_unfinished(state))
    if revision == database.SCHEMA_HEAD:
        require_control(state)
    elif state.control is not None and not state.uninitialized:
        raise DatabaseStartupError(_FOREIGN_APP_CONFIG)
    return state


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


def _read_status(
    cursor,
    backend: str,
    target: str,
    *,
    count: bool = True,
    allow_unfinished: bool = False,
) -> DatabaseStatus:
    def query(sql):
        cursor.execute(sql)
        return cursor.fetchall()

    if cursor is None:
        return DatabaseStatus(target, None)
    names = {row[0] for row in query(_TABLE_QUERIES[backend])}
    revision = _classify(backend, names, query)
    if revision is not None and _APP_CONFIG.name in names and not allow_unfinished:
        _check_app_config(query, revision)
    counts, configuration = (), None
    if count and revision == database.SCHEMA_HEAD:
        counts = tuple((table, query(f"SELECT COUNT(*) FROM {table}")[0][0]) for table in _COUNT_ORDER)
        if not allow_unfinished:
            configuration = stored_configuration(query, app_config_state(query))
    return DatabaseStatus(target, revision, counts, configuration)


def _sqlite_status(path: str, **options: bool) -> DatabaseStatus:
    with database.sqlite_reader(Path(path)) as cursor:
        return _read_status(cursor, "sqlite", f"sqlite at {path}", **options)


def database_status(*, url: URL | None = None, allow_unfinished: bool = False) -> DatabaseStatus:
    """Inspect one resolved destination without starting the application or migrating.

    An unfinished schema step is refused unless the caller is the command that finishes it.
    """
    return _inspect(
        lambda cursor, backend, target: _read_status(cursor, backend, target, allow_unfinished=allow_unfinished), url
    )


class StartupControl(NamedTuple):
    # What the database records, or what its upgrade is going to record.
    control: control_record.ControlRecord
    # The schema is at this version already, so the previous release no longer starts on it.
    upgraded: bool


def startup_control() -> StartupControl:
    """What the configuration steps of this start will find once the schema is upgraded. Changes nothing."""

    def read(cursor, backend: str, _target: str) -> StartupControl:
        def query(sql):
            cursor.execute(sql)
            return cursor.fetchall()

        names = set() if cursor is None else {row[0] for row in query(_TABLE_QUERIES[backend])}
        revision = _classify(backend, names, query) if names else None
        recorded = None
        if revision is not None and _APP_CONFIG.name in names:
            recorded = _check_app_config(query, revision).control
        control = recorded or control_record.new(_classify_origin(backend, names, query))
        return StartupControl(control, revision == database.SCHEMA_HEAD)

    return _inspect(read)


def _inspect[T](read: Callable[..., T], url: URL | None = None) -> T:
    """`read(cursor, backend, target)` over a read-only connection. The cursor is None without a SQLite file."""
    try:
        url = url or database.resolve_database_url(read_only=True)
        backend = url.get_backend_name()
        if backend == "sqlite":
            with database.sqlite_reader(Path(url.database)) as cursor:
                return read(cursor, backend, f"sqlite at {url.database}")
        target = database.database_target(url).split("://", 1)[1]
        with database.server_reader(url) as (cursor, version):
            return read(cursor, backend, f"{backend} {version} at {target}")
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


def _verify_app_config(connection: Connection, inspector) -> None:
    """Column types and constraint names. The table may predate this process, so shape is all we know of it."""

    def types(columns) -> dict[str, str]:
        # The first word keeps the length and precision and drops a reflected charset or collation.
        return {name: kind.compile(dialect=connection.dialect).split()[0] for name, kind in columns}

    name = _APP_CONFIG.name
    if types((c["name"], c["type"]) for c in inspector.get_columns(name)) != types(
        (c.name, c.type) for c in _APP_CONFIG.columns
    ):
        _incomplete(f"{name} column types")
    expected = {c.name for c in _APP_CONFIG.constraints if isinstance(c, CheckConstraint)}
    if {c["name"] for c in inspector.get_check_constraints(name)} != expected:
        _incomplete(f"{name} checks")


def _verify_schema(connection: Connection, tables: Collection[str] = _TABLES) -> None:
    inspector = inspect(connection)
    missing = set(tables) - set(inspector.get_table_names())
    if missing:
        _incomplete(min(missing))
    if connection.dialect.name == "mysql":
        _require_innodb(lambda sql: connection.exec_driver_sql(sql).all(), set(tables))
    if _APP_CONFIG.name in tables:
        _verify_app_config(connection, inspector)
    for table in Base.metadata.sorted_tables:
        if table.name not in tables:
            continue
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


def _query(connection: Connection):
    return lambda sql: connection.exec_driver_sql(sql).all()


def _has_app_config(connection: Connection) -> bool:
    return inspect(connection).has_table(_APP_CONFIG.name)


def _leftover_state(connection: Connection) -> control_record.AppConfigState:
    """The app_config an interrupted step left below its own revision: exactly our table, or a refusal."""
    try:
        _verify_schema(connection, {_APP_CONFIG.name})
    except DatabaseStartupError:
        raise DatabaseStartupError(_FOREIGN_APP_CONFIG) from None
    return app_config_state(_query(connection))


def _recorded_state(connection: Connection, revision: str | None) -> control_record.AppConfigState | None:
    """Check app_config before serving or migrating; None when the database has none yet."""
    if revision is None or not _has_app_config(connection):
        return None
    if revision != database.SCHEMA_HEAD:
        _leftover_state(connection)
    return _check_app_config(_query(connection), revision)


def _upgrade_origin(connection: Connection) -> str:
    names = set(inspect(connection).get_table_names())
    return _classify_origin(connection.dialect.name, names, _query(connection))


def _classify_origin(backend: str, names: set[str], query) -> str:
    """Classify the installation before 2.0 touches it (control_record.ORIGINS).

    Reads rows and files directly: an account loader would seed the default admin and turn
    a fresh database into an old one.
    """
    if "users" in names and query("SELECT 1 FROM users LIMIT 1"):
        return control_record.LEGACY_DATABASE
    if backend != "sqlite":
        return control_record.FRESH
    # Deferred: accounts are not needed to inspect or check a schema.
    from another_s3_manager import migration

    try:
        accounts = migration.read_legacy_accounts()
    except (OSError, ValueError) as error:
        # Recording "fresh" now would be permanent, and fixing the file could not correct it.
        raise DatabaseStartupError(
            f"The accounts in users.json and bans.json cannot be imported: {error}. "
            "Fix or delete the file, then try again."
        ) from None
    return control_record.LEGACY_SQLITE_FILES if accounts.users else control_record.FRESH


def _control(connection: Connection, state: control_record.AppConfigState | None) -> control_record.ControlRecord:
    """The recorded control record, or the one that the upgrade is going to record."""
    recorded = state.control if state is not None else None
    return recorded or control_record.new(_upgrade_origin(connection))


def _ensure_server(
    connection: Connection, cfg: Config, lock_timeout: int, migrate: bool, preflight: Preflight | None
) -> str | None:
    _migration_lock(connection, lock_timeout)
    with connection.begin():
        previous = schema_state(connection)
        state = _recorded_state(connection, previous)
        if preflight is not None:
            # Under the lock: what another process is still creating must not be judged.
            preflight(_control(connection, state))
        if previous is None:
            if not migrate:
                raise DatabaseStartupError(_NEEDS_MIGRATION)
            _log_upgrade(previous)
            Base.metadata.create_all(connection, checkfirst=False)
            logger.info("Verifying the database schema.")
            _verify_schema(connection)
            # Before the stamp, like the revision does for an upgrade.
            insert_control(connection, control_record.FRESH)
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
            cfg.attributes["app_config_origin"] = _control(connection, state).origin
            _log_upgrade(previous)
            command.upgrade(cfg, "head")
            logger.info("Verifying the database schema.")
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


def _log_upgrade(previous: str | None) -> None:
    """Before the upgrade, which can take long on a large or slow database."""
    if previous is None:
        logger.info("Creating the database schema at %s.", database.SCHEMA_HEAD)
    else:
        logger.info("Upgrading the database schema from %s to %s.", previous, database.SCHEMA_HEAD)


def insert_control(connection: Connection, origin: str) -> None:
    """Write the control row of a database created from the models."""
    connection.execute(
        _APP_CONFIG.insert().values(id=0, generation=0, control=control_record.new(origin).dump(), updated_by="schema")
    )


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


def ensure_schema(
    *, lock_timeout: int = 60, explicit: bool = False, url: URL | None = None, preflight: Preflight | None = None
) -> str | None:
    """Check or migrate the schema and return its previous revision (None for a new database).

    `explicit`: an operator's command, which ASM_DB_MIGRATE_ON_START doesn't restrain.
    `preflight` runs before anything changes: under the migration lock, or before a SQLite file is created.
    """
    migrate = explicit or _migrate_on_start()
    # Copy pins its destination and must never display a driver exception's text.
    pinned_target = url is not None
    try:
        url = url or database.startup_url(read_only=not migrate)
        if preflight is not None and url.get_backend_name() == "sqlite":
            preflight(startup_control().control)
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
                state = _recorded_state(connection, previous)
                # env.py takes the writer lock: never enter it when there is nothing to migrate.
                if previous != database.SCHEMA_HEAD:
                    cfg.attributes["app_config_origin"] = _control(connection, state).origin
                    # End reflection's autobegin before Alembic changes foreign_keys.
                    connection.rollback()
                    _log_upgrade(previous)
                    command.upgrade(cfg, "head")
                logger.info("database: sqlite at %s", connection.engine.url.database)
                return previous
            previous = _ensure_server(connection, cfg, lock_timeout, migrate, preflight)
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


def downgrade_schema(
    target: str, *, lock_timeout: int = 60, check_export: Callable[[Callable[[str], list]], None] | None = None
) -> Downgrade | None:
    """Downgrade a stopped ASM's schema to an older published revision.

    Returns None when the database is already at the target. Refuses a fresh
    database and a database older than the target. The lock excludes a concurrent
    startup migration, not a running server: ASM must be stopped (docs/database.md).
    Every step commits on its own and running the command again resumes it.

    `check_export` proves, reading through the connection it gets, that the operator holds the
    stored configuration in the form the older release reads. Stored configuration is dropped
    only after it returned in this very run; a database without one takes none.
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
                result = _downgrade(connection, cfg, target, check_export)
            else:
                _migration_lock(connection, lock_timeout)
                cfg.attributes["server_upgrade"] = True
                result = _downgrade(connection, cfg, target, check_export)
        except DatabaseStartupError:
            raise
        except Exception as error:
            raise DatabaseStartupError(_schema_diagnostic(connection, error)) from None
        if result is not None:
            logger.info("Schema downgraded from %s to %s.", result.previous, target)
        return result


@contextmanager
def _transaction(connection: Connection) -> Iterator[None]:
    """One durable step of the downgrade, with bounded waits."""
    # End reflection's autobegin first.
    connection.rollback()
    with connection.begin():
        if connection.dialect.name == "postgresql":
            # MySQL sessions already carry lock_wait_timeout = 60 from the migration lock.
            connection.exec_driver_sql("SET LOCAL lock_timeout = '60s'")
            connection.exec_driver_sql("SET LOCAL statement_timeout = '60s'")
        yield


def _move_revision(connection: Connection, cfg: Config, action, target: str) -> None:
    """Run one Alembic command (downgrade or stamp) as its own durable step."""
    if connection.dialect.name == "sqlite":
        # env.py changes foreign_keys outside a transaction, then owns one for the whole run.
        connection.rollback()
        action(cfg, target)
    else:
        with _transaction(connection):
            action(cfg, target)


def _downgrade(connection: Connection, cfg: Config, target: str, check_export=None) -> Downgrade | None:
    revision = schema_state(connection)
    if revision is None:
        raise DatabaseStartupError(_NOTHING_TO_DOWNGRADE)
    if _has_app_config(connection):
        # An unfinished downgrade started at the revision that added app_config, whatever the stamp says now.
        previous = _APP_CONFIG_REVISION
        _leave_app_config(connection, cfg, revision, target, check_export)
    elif revision == target:
        return None
    elif target not in {script.revision for script in _scripts().iterate_revisions(revision, "base")}:
        raise DatabaseStartupError(f"The database schema is at {revision}, which is older than {target}.")
    else:
        previous = revision
        _move_revision(connection, cfg, command.downgrade, target)
    if schema_state(connection) != target:
        _incomplete("alembic_version")
    return Downgrade(previous, target, tuple(sorted(_tables_at(previous) - _tables_at(target))))


def _mark_downgrade(connection: Connection, control: control_record.ControlRecord, target: str) -> None:
    """Record the target before anything changes. An unfinished downgrade may go further down, never back up."""
    recorded = control.downgrade_target
    if recorded == target:
        return
    order = control_record.DOWNGRADE_TARGETS
    if recorded is not None and order.index(target) < order.index(recorded):
        raise DatabaseStartupError(
            f"A schema downgrade to {recorded} was started and did not finish. Finish it with: "
            f"asm db downgrade --to {recorded}, with the same --config-file"
            if control.mode != "uninitialized"
            else _unfinished_downgrade(recorded)
        )
    marked = replace(control, downgrade_target=target)
    connection.execute(
        _APP_CONFIG.update()
        .where(_APP_CONFIG.c.id == 0)
        .values(control=marked.dump(), updated_at=datetime.now(UTC), updated_by="schema")
    )


def _require_export(connection: Connection, state: control_record.AppConfigState, check_export) -> None:
    """Nothing is marked or dropped, on the first run or a later one, before the export is proved current."""
    require_control(state)
    if state.uninitialized:
        if check_export is not None:
            raise DatabaseStartupError(
                "The database holds no configuration, so there is no export to compare. Run the downgrade without "
                "--config-file."
            )
    elif check_export is None:
        raise DatabaseStartupError(_UNFINISHED_CONFIGURATION if state.downgrading else _CONFIGURATION_NOT_EXPORTED)
    else:
        check_export(_query(connection))


def _leave_app_config(connection: Connection, cfg: Config, revision: str, target: str, check_export=None) -> None:
    """Go from c200a001 to `target`: check and mark, move revision by revision, check the result, drop app_config last.

    MySQL commits every DDL statement on its own, so the table outlives every other change and
    its mark tells an interrupted downgrade from anything else. No server starts on a marked
    table (`_check_app_config`), and running the same command again resumes at any point.
    """
    at_head = revision == _APP_CONFIG_REVISION
    with _transaction(connection):
        if at_head:
            # A publication is either in the state compared below, or it waits and then refuses the mark.
            database.begin_write(connection)
        state = app_config_state(_query(connection)) if at_head else _leftover_state(connection)
        if not at_head and not state.downgrading:
            raise DatabaseStartupError(_UNFINISHED_UPGRADE)
        _require_export(connection, state, check_export)
        _mark_downgrade(connection, state.control, target)
    if at_head:
        cfg.attributes["app_config_downgrade"] = True
        _move_revision(connection, cfg, command.downgrade, _GRANTS_REVISION)
        revision = _GRANTS_REVISION
    if revision == _GRANTS_REVISION and target != _GRANTS_REVISION:
        # schema_state() admits c180a001 without its table only while the mark says who dropped it:
        # then nothing but the revision is left to move.
        dropped = not _TABLES_ADDED_BY[_GRANTS_REVISION] <= set(inspect(connection).get_table_names())
        _move_revision(connection, cfg, command.stamp if dropped else command.downgrade, target)
    # Table presence on every engine; the full catalog where the models describe it exactly.
    try:
        if schema_state(connection) != target:
            _incomplete("alembic_version")
        if connection.dialect.name != "sqlite":
            _verify_schema(connection, _tables_at(target))
    except DatabaseStartupError:
        raise DatabaseStartupError(
            f"The schema does not match revision {target}; app_config was kept. Restore a complete ASM backup."
        ) from None
    with _transaction(connection):
        _APP_CONFIG.drop(connection)
