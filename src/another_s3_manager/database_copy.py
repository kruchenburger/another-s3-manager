"""Copy a single read-only SQLite snapshot to a stopped ASM server database."""

import os
import re
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from itertools import batched, zip_longest
from pathlib import Path

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, String, Table, func, select, text
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Session

from another_s3_manager import configuration, constants, database, schema
from another_s3_manager.models import Base

_TABLES = tuple(
    Base.metadata.tables[name]
    for name in ("users", "user_roles", "bans", "api_tokens", "user_identities", "oidc_login_transactions")
)
# Never copied: live refresh-token hashes must not move between databases. A replaced
# target loses its rows with the users they belong to; users connect their apps again.
_NOT_COPIED = (Base.metadata.tables["oauth_grants"],)
# Travels with the accounts, byte for byte. Never counted: every target already has a control
# row of its own, and stored configuration is named by its mode and generation.
_CONFIG = Base.metadata.tables["app_config"]
_BATCH = 500
# Bytes each unbounded MySQL text type holds; PostgreSQL text has no practical bound.
_TEXT_BYTES = {"mysql": {"TEXT": 65535, "MEDIUMTEXT": 16777215}}
_SOURCE_CHANGED = "The SQLite database changed during the copy. Stop ASM and run asm db copy again."


class CopyError(RuntimeError):
    """Only operator-safe diagnostics may cross the CLI boundary."""


def _key(value) -> str:
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]+", value):
        return value[:8]
    return "?"


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@lru_cache
def _mysql_type(column: Column) -> str:
    return column.type.compile(dialect=mysql.dialect())


def _convert(column, value, text_bytes: Mapping[str, int] | None = None):
    if value is None:
        if not column.nullable:
            raise ValueError("unexpected NULL")
        return None
    kind = column.type
    if isinstance(kind, String):
        if not isinstance(value, str):
            raise ValueError("expected text")
        if kind.length is not None and len(value) > kind.length:
            raise ValueError(f"text exceeds {kind.length} characters")
        if "\0" in value:
            raise ValueError("text contains a NUL character")
        if kind.length is None and text_bytes is not None:
            name = _mysql_type(column)
            if len(value.encode("utf-8", "surrogatepass")) > text_bytes[name]:
                raise ValueError(f"text exceeds {text_bytes[name]} bytes (MySQL {name} limit)")
    elif isinstance(kind, Integer):
        bits = 64 if isinstance(kind, BigInteger) else 32
        if not isinstance(value, int) or not -(2 ** (bits - 1)) <= value < 2 ** (bits - 1):
            raise ValueError(f"expected a signed {bits}-bit integer")
    elif isinstance(kind, Boolean):
        if value not in (0, 1):
            raise ValueError("expected 0 or 1")
        return bool(value)
    elif isinstance(kind, DateTime):
        try:
            return _utc(datetime.fromisoformat(value))
        except (ValueError, TypeError, OverflowError):
            raise ValueError("invalid timestamp") from None
    return value


def _rows(
    cursor: sqlite3.Cursor,
    table: Table,
    cutoff: datetime,
    report: Callable[[str], None] | None = None,
    text_bytes: Mapping[str, int] | None = None,
) -> Iterator[dict]:
    # Only model identifiers enter the query. Check parents on the same snapshot.
    pk = next(iter(table.primary_key)).name
    names = table.columns.keys()
    fields = ", ".join(f"s.{name}" for name in names)
    parent = "EXISTS (SELECT 1 FROM users WHERE id=s.user_id)" if report and table.foreign_keys else "1"
    cursor.execute(f"SELECT {fields}, {parent} FROM {table.name} AS s ORDER BY s.{pk}")
    for raw in cursor:
        row = dict(zip(names, raw))
        for column in table.columns:
            try:
                row[column.name] = _convert(column, row[column.name], text_bytes)
            except ValueError as error:
                if report is None:
                    raise CopyError("Invalid source row.") from None
                report(f"{table.name}.{column.name} of row {_key(row[pk])}: {error}")
        if report and not raw[-1]:
            report(f"{table.name}.user_id of row {_key(row[pk])}: missing parent user")
        if table.name == "oidc_login_transactions":
            if not isinstance(row["expires_at"], datetime) or row["expires_at"] <= cutoff:
                continue
        yield row


def _check_source_config(cursor: sqlite3.Cursor, warn: Callable[[str], None] | None) -> None:
    def query(sql):
        return cursor.execute(sql).fetchall()

    state = schema.app_config_state(query)
    if state.downgrading:
        raise CopyError("A schema downgrade of the source database did not finish. Finish it before copying.")
    schema.require_control(state)
    if state.uninitialized:
        # An empty target would lose the configuration that still waits in the file of this installation.
        raise CopyError(
            "The source database has no recorded configuration mode yet. Start this ASM version once on the SQLite "
            "database, then run the copy again."
        )
    # The key this deployment uses: the one the copy must open with as well.
    key_source = configuration.select_key_source(os.environ, constants.peek_db_path().parent)
    try:
        warnings = configuration.check_copyable(query, key_source)
    except configuration.OperatorRefusal as error:
        raise CopyError(error.reason) from None
    except configuration.ConfigUnavailable as error:
        raise CopyError(
            f"The source database holds configuration that cannot be copied: {error}. Nothing was changed."
        ) from None
    for warning in warnings if warn else ():
        warn(warning)


def _preflight(
    cursor: sqlite3.Cursor,
    cutoff: datetime,
    text_bytes: Mapping[str, int] | None = None,
    warn: Callable[[str], None] | None = None,
) -> dict[str, int]:
    if not cursor.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alembic_version'").fetchone():
        raise CopyError("The source must be a SQLite database file.")
    revisions = cursor.execute("SELECT version_num FROM alembic_version").fetchmany(2)
    if revisions != [(database.SCHEMA_HEAD,)]:
        revision = revisions[0][0] if len(revisions) == 1 else None
        if not isinstance(revision, str) or not re.fullmatch(r"[\w.-]{1,32}", revision):
            revision = "unknown"
        raise CopyError(
            f"The source database is at revision {revision}; this ASM version needs {database.SCHEMA_HEAD}. "
            "Start this ASM version once on the SQLite database, then run the copy again."
        )
    _check_source_config(cursor, warn)
    issues = []
    total = 0

    def report(message):
        nonlocal total
        total += 1
        if total <= 20:
            issues.append(message)

    counts = {table.name: sum(1 for _ in _rows(cursor, table, cutoff, report, text_bytes)) for table in _TABLES}
    for _ in _rows(cursor, _CONFIG, cutoff, report, text_bytes):
        pass
    if issues:
        if total > len(issues):
            issues.append(f"… and {total - len(issues)} more")
        raise CopyError("Cannot copy:\n" + "\n".join(issues))
    return counts


@contextmanager
def _writing(table: Table, first, last):
    try:
        yield
    except Exception as error:
        cause = getattr(error, "orig", None) or error
        state = getattr(cause, "sqlstate", None)
        code = ""
        # Prefer the driver's numeric error (PyMySQL: args[0], e.g. 1062); psycopg only has SQLSTATE.
        if cause.args and isinstance(cause.args[0], int) and not isinstance(cause.args[0], bool):
            code = f", {cause.args[0]}"
        elif isinstance(state, str) and re.fullmatch("[0-9A-Z]{5}", state):
            code = f", {state}"
        raise CopyError(
            f"Copy failed while writing {table.name} (rows {_key(first)}–{_key(last)}): "
            f"{type(cause).__name__}{code}. Nothing was changed."
        ) from None


def _check_counts(counts: dict[str, int], replace: bool, confirmed: dict[str, int] | None = None):
    if not replace and any(counts.values()):
        raise CopyError(
            f"The target database already has data (users {counts['users']}, api_tokens {counts['api_tokens']}). "
            "Pass --replace to delete it first."
        )
    if replace and confirmed is not None:
        for name, count in counts.items():
            if count != confirmed[name]:
                raise CopyError(
                    f"The target database changed since you confirmed ({name}: {confirmed[name]} rows, now {count}). "
                    "Nothing was changed. Run the copy again."
                )


def _bounds(session: Session, table: Table):
    pk = next(iter(table.primary_key))
    return session.execute(select(func.min(pk), func.max(pk))).one()


def _restart_sequence(session: Session, table: Table):
    # PostgreSQL supplies a schema-qualified, quoted identifier. RESTART rolls back with the rows.
    first, last = _bounds(session, table)
    with _writing(table, first, last):
        sequence = session.scalar(text("SELECT pg_get_serial_sequence(:name, 'id')"), {"name": table.name})
        if sequence is None:
            raise RuntimeError("Missing sequence")
        next_id = 1 if last is None else last + 1
        session.connection().exec_driver_sql(f"ALTER SEQUENCE {sequence} RESTART WITH {next_id}")


def _verify_table(session: Session, cursor: sqlite3.Cursor, cutoff: datetime, table: Table):
    pk = next(iter(table.primary_key))
    # Match SQLite BINARY order for ledger hashes. MySQL already uses utf8mb4_0900_bin.
    order = pk.collate("C") if isinstance(pk.type, String) and session.get_bind().dialect.name == "postgresql" else pk
    query = select(table).order_by(order).execution_options(yield_per=_BATCH)
    with session.execute(query) as result:
        for expected, actual in zip_longest(_rows(cursor, table, cutoff), result.mappings()):
            if expected is None or actual is None or expected[pk.name] != actual[pk.name]:
                key = min(row[pk.name] for row in (expected, actual) if row is not None)
                name = pk.name
            else:
                key = expected[pk.name]
                for name, value in expected.items():
                    found = actual[name]
                    if isinstance(found, datetime):
                        found = _utc(found)
                    if value != found:
                        break
                else:
                    continue
            raise CopyError(
                f"Copy verification failed for {table.name} (row {_key(key)}, column {name}). Nothing was changed."
            )


def _verify(session: Session, cursor: sqlite3.Cursor, cutoff: datetime):
    for table in _TABLES:
        _verify_table(session, cursor, cutoff, table)


def _check_target_config(session: Session, replace: bool, confirmed: schema.StoredConfiguration | None):
    """Only the bookkeeping row of an unused schema counts as empty. Read inside the copy transaction."""

    def query(sql):
        return session.connection().exec_driver_sql(sql).all()

    state = schema.app_config_state(query)
    if state.downgrading:
        raise CopyError("A schema downgrade of the target database did not finish. Finish it before copying.")
    if not replace and not state.uninitialized:
        raise CopyError("The target database already holds configuration. Pass --replace to delete it first.")
    if replace and schema.stored_configuration(query, state) != confirmed:
        raise CopyError(
            "The configuration in the target database changed since you confirmed. Nothing was changed. "
            "Run the copy again."
        )


def _transfer(
    session: Session,
    cursor: sqlite3.Cursor,
    cutoff: datetime,
    replace: bool,
    confirmed: dict[str, int],
    confirmed_config: schema.StoredConfiguration | None,
):
    database.begin_write(session)
    counts = {table.name: session.scalar(select(func.count()).select_from(table)) for table in _TABLES}
    _check_counts(counts, replace, confirmed)
    _check_target_config(session, replace, confirmed_config)
    # The snapshot can't have changed, but the key that must open the copy can.
    _check_source_config(cursor, None)
    if replace:
        for table in (*_NOT_COPIED, *reversed(_TABLES)):
            with _writing(table, *_bounds(session, table)):
                session.execute(table.delete())
    dialect = session.get_bind().dialect.name
    if dialect == "mysql":
        # SQLite allows an explicit zero primary key. Preserve it without changing AUTO_INCREMENT.
        session.execute(text("SET SESSION sql_mode = CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'NO_AUTO_VALUE_ON_ZERO')"))
    for table in _TABLES:
        pk = next(iter(table.primary_key)).name
        for batch in batched(_rows(cursor, table, cutoff), _BATCH):
            with _writing(table, batch[0][pk], batch[-1][pk]):
                session.execute(table.insert(), list(batch))
    with _writing(_CONFIG, 0, 1):
        # The source's upgrade origin replaces the one the target got when its schema was created.
        session.execute(_CONFIG.delete())
        session.execute(_CONFIG.insert(), list(_rows(cursor, _CONFIG, cutoff)))
    if dialect == "postgresql":
        for table in _TABLES:
            if "id" in table.c:
                _restart_sequence(session, table)
    _verify(session, cursor, cutoff)
    _verify_table(session, cursor, cutoff, _CONFIG)


def _with_note(message: str, created: bool) -> CopyError:
    return CopyError(f"{message}\nThe newly created target schema remains empty." if created else message)


def copy_database(
    source: str | None,
    target: str | None,
    replace: bool,
    confirm: Callable[[Path, str, dict[str, int], dict[str, int] | None, schema.StoredConfiguration | None], bool]
    | None,
    warn: Callable[[str], None] | None = None,
) -> dict[str, int]:
    """Keep the source snapshot open through preflight, confirmation and verification.

    `confirm` gets what a replacement deletes (the counts, and the stored configuration if there
    is one); `warn` hears about roles that are copied although nobody can use them now.
    """
    cutoff = datetime.now(UTC)
    url = database.resolve_database_url(override=target, require_target=True)
    if url.get_backend_name() == "sqlite":
        raise CopyError("The target must be a PostgreSQL or MySQL database.")
    if source and "://" in source:
        raise CopyError("The source must be a SQLite database file.")
    path = Path(source) if source is not None else constants.peek_db_path()
    created = False
    # False while the source is opened and pre-checked; open errors there describe the file itself.
    opened = False
    try:
        if path.is_dir():
            raise CopyError("The source must be a SQLite database file.")
        with database.sqlite_snapshot(path, track=True) as snapshot:
            if snapshot is None:
                raise CopyError(f"No SQLite database at {path}.")
            cursor = snapshot.cursor
            counts = _preflight(cursor, cutoff, _TEXT_BYTES.get(url.get_backend_name()), warn)
            opened = True
            status = schema.database_status(url=url)
            if status.revision not in (None, database.SCHEMA_HEAD):
                # Before any write: a refused copy must never migrate a database an older
                # ASM may still need, and a behind schema has no counts to confirm.
                raise CopyError(
                    f"The target database is at revision {status.revision}; this ASM version needs "
                    f"{database.SCHEMA_HEAD}. Run asm db migrate against it first, then run the copy again."
                )
            previous = dict(status.counts)
            confirmed = {table.name: previous.get(table.name, 0) for table in _TABLES}
            _check_counts(confirmed, replace)
            deleted = (confirmed, status.configuration) if replace else (None, None)
            if confirm and not confirm(path, database.database_target(url), counts, *deleted):
                raise CopyError("Copy cancelled.")
            created = schema.ensure_schema(explicit=True, url=url) is None
            with database.migration_connection(url=url) as connection, Session(connection) as session, session.begin():
                _transfer(session, cursor, cutoff, replace, confirmed, status.configuration)
                # A running ASM may have committed after the snapshot; those writes would be lost.
                if snapshot.changed():
                    raise CopyError(_SOURCE_CHANGED)
            return counts
    except sqlite3.Error as error:
        if opened:
            # Never the driver text: it can quote values.
            raise _with_note(
                f"Copy failed while reading the SQLite database ({type(error).__name__}). Nothing was changed.",
                created,
            ) from None
        if getattr(error, "sqlite_errorcode", None) in (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_ERROR):
            raise CopyError("The source must be a SQLite database file.") from None
        reason = getattr(error, "sqlite_errorname", type(error).__name__)
        raise CopyError(f"Cannot open {path} read-only ({reason}). Stop ASM and check file permissions.") from None
    except OSError as error:
        if opened:
            suffix = " The newly created target schema remains empty." if created else ""
            raise CopyError(f"Copy failed ({type(error).__name__}).{suffix}") from None
        raise CopyError(
            f"Cannot open {path} read-only ({type(error).__name__}). Stop ASM and check file permissions."
        ) from None
    except (schema.DatabaseStartupError, database.DatabaseError, CopyError) as error:
        if created:
            raise _with_note(str(error), created) from None
        raise
    except Exception as error:
        suffix = " The newly created target schema remains empty." if created else ""
        raise CopyError(f"Copy failed ({type(error).__name__}).{suffix}") from None
