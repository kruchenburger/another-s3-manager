"""SQLAlchemy engine and session management.

Sync engines for SQLite, PostgreSQL and MySQL.
The engine is module-level (lazy-initialized) so callers don't pass it around.
"""

import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from functools import partial
from pathlib import Path
from typing import Generator, Optional
from urllib.parse import parse_qsl

from sqlalchemy import URL, Connection, Engine, create_engine, event, make_url, pool, text
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session, sessionmaker

from another_s3_manager.constants import SQLITE_JOURNAL_MODE, LocationError, get_db_path, peek_db_path

logger = logging.getLogger(__name__)

# Milliseconds SQLite will wait for a lock before raising "database is locked",
# instead of failing immediately. 5s comfortably rides out a normal write
# transaction (single-row inserts/updates take milliseconds) even with R001's
# ~40 concurrent worker threads hammering the DB, but still surfaces a genuinely
# stuck/deadlocked connection as a request-scoped error within a few seconds
# rather than hanging indefinitely.
_BUSY_TIMEOUT_MS = 5000
SCHEMA_HEAD = "c200a001"
# Server databases (PostgreSQL, MySQL) start here; every earlier revision is SQLite-only.
SERVER_BASELINE = "c131a001"


@event.listens_for(Engine, "connect")
def _enable_sqlite_pragmas(dbapi_connection, _connection_record):
    # SQLite ships with FK enforcement OFF by default — we need it ON
    # so DB-level ON DELETE CASCADE actually works.
    if not dbapi_connection.__class__.__module__.startswith("sqlite"):
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")

        # busy_timeout is a per-connection setting (SQLite does not persist it),
        # so it must be reissued on every new connection.
        cursor.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")

        # journal_mode is persisted in the database file header, so setting it
        # again on every connection is a harmless no-op once it has taken
        # effect once — but doing it unconditionally is simpler and cheaper
        # than tracking "has this file already been switched" ourselves, and
        # it's also what re-applies WAL if an operator ever restores a DELETE
        # mode backup file into place.
        #
        # WAL requires a real POSIX-locking, mmap-capable filesystem for its
        # -wal/-shm sidecar files. It is unsafe (can silently corrupt the
        # database) on NFS/SMB shares and some Docker Desktop bind mounts on
        # Windows/macOS. SQLITE_JOURNAL_MODE lets an operator on such a
        # filesystem opt back into the traditional DELETE (rollback journal)
        # mode; see .env.example.
        cursor.execute(f"PRAGMA journal_mode={SQLITE_JOURNAL_MODE}")
        (actual_mode,) = cursor.fetchone()
        if actual_mode.lower() != SQLITE_JOURNAL_MODE:
            # SQLite declined the requested mode (e.g. the VFS doesn't support
            # the shared memory WAL needs) and silently kept whatever mode was
            # already active — this is not corruption, but it does mean the
            # throughput win this pragma exists for isn't happening.
            logger.warning(
                "SQLite requested journal_mode=%s but %s is active instead — "
                "the DATA_DIR filesystem may not support the requested mode "
                "(e.g. no mmap/shared-memory support, common on some network "
                "or Docker Desktop bind mounts).",
                SQLITE_JOURNAL_MODE,
                actual_mode,
            )

        # synchronous=NORMAL is only safe to pair with WAL: WAL's own commit
        # protocol still guarantees consistency, so NORMAL just trades "an
        # fsync on every commit" for "an fsync only at WAL checkpoints" — the
        # only downside is losing the last few committed transactions on an
        # OS/power failure, never database corruption. With a rollback
        # journal (DELETE mode), NORMAL drops a safety fsync that mode
        # actually relies on, so we leave SQLite's default (FULL) there.
        if actual_mode.lower() == "wal":
            cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


_engine: Optional[Engine] = None
_SessionLocal: Optional[sessionmaker[Session]] = None
_init_lock = threading.Lock()


def _statement_op(statement: Optional[str]) -> str:
    """Classify a SQL statement by its leading verb, shared by the duration
    and error listeners so both use the same SELECT|INSERT|UPDATE|DELETE|OTHER vocabulary."""
    op = statement.lstrip().split(" ", 1)[0].upper() if statement else "OTHER"
    return op if op in ("SELECT", "INSERT", "UPDATE", "DELETE") else "OTHER"


def _register_query_metrics(engine: Engine) -> None:
    """Emit as3m_db_query_duration_seconds and as3m_db_errors_total for every SQLAlchemy query."""
    from another_s3_manager.metrics import db_errors_total, db_query_duration_seconds

    @event.listens_for(engine, "before_cursor_execute")
    def _q_start(conn, cursor, statement, parameters, context, executemany):  # noqa: ARG001
        conn.info["_q_start"] = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _q_end(conn, cursor, statement, parameters, context, executemany):  # noqa: ARG001
        start = conn.info.pop("_q_start", time.perf_counter())
        duration = time.perf_counter() - start
        db_query_duration_seconds.labels(operation=_statement_op(statement)).observe(duration)

    # NOTE: as of SQLAlchemy 2.0 this event lives on DialectEvents (moved from
    # ConnectionEvents), but registration still targets the Engine — see
    # DialectEvents.handle_error's own docstring ("The event remains
    # registered by using the Engine as the event target"). Verified against
    # the installed sqlalchemy==2.0.49. This listener is observation-only: it
    # never raises, swallows, or returns a replacement exception, so
    # session_scope()'s error handling is untouched.
    @event.listens_for(engine, "handle_error")
    def _q_error(exception_context):  # noqa: ARG001
        statement = getattr(exception_context, "statement", None)
        db_errors_total.labels(operation=_statement_op(statement)).inc()


class DatabaseError(RuntimeError):
    """A database diagnostic safe for startup logs."""


_DRIVERS = {
    "postgres": "postgresql+psycopg",
    "postgresql": "postgresql+psycopg",
    "postgresql+psycopg": "postgresql+psycopg",
    "mysql": "mysql+pymysql",
    "mysql+pymysql": "mysql+pymysql",
    "sqlite": "sqlite",
}
_PARAMETERS = {
    "postgresql": ("sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout", "application_name"),
    "mysql": ("ssl_ca", "ssl_cert", "ssl_key", "ssl_check_hostname", "connect_timeout", "charset"),
    "sqlite": (),
}
_INVALID_URL = "DATABASE_URL is not a valid database URL."


def _database_setting() -> str:
    filename = os.getenv("DATABASE_URL_FILE")
    if filename is None:
        return os.getenv("DATABASE_URL", "")
    try:
        value = Path(filename).read_text(encoding="utf-8").rstrip("\n")
    except (OSError, ValueError):
        raise DatabaseError("DATABASE_URL_FILE is set but the file cannot be read.") from None
    if not value:
        raise DatabaseError("DATABASE_URL_FILE is set but the file is empty.")
    return value


def _server_environment(backend: str) -> None:
    if backend == "postgresql":
        for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE"):
            if name in os.environ:
                raise DatabaseError(
                    f"{name} is set in the environment and would override the server named in DATABASE_URL. Unset it."
                )


def resolve_database_url(*, read_only: bool = False, override: str | None = None, require_target: bool = False) -> URL:
    """Resolve exactly one target. Never fall back after a configured URL fails."""
    raw = _database_setting() if override is None else override
    if not raw:
        if require_target:
            raise DatabaseError("No target database: set DATABASE_URL or pass --to.")
        try:
            return URL.create("sqlite", database=str(peek_db_path() if read_only else get_db_path()))
        except LocationError as error:
            raise DatabaseError(str(error)) from None
    body, _, query = raw.partition("?")
    scheme, sep, rest = body.partition("://")
    if not sep or not re.fullmatch(r"[a-zA-Z][\w.-]*(?:\+[\w.-]+)?", scheme) or not raw.isprintable():
        raise DatabaseError(_INVALID_URL)
    if scheme not in _DRIVERS:
        engine, _, driver = scheme.partition("+")
        if driver and engine in _DRIVERS:
            raise DatabaseError(
                f"DATABASE_URL names the driver '{driver}'. ASM ships psycopg for PostgreSQL and PyMySQL for MySQL: "
                "use postgresql:// or mysql://."
            )
        raise DatabaseError(
            f"DATABASE_URL uses the unsupported scheme '{engine}'. Supported: sqlite, postgresql, mysql."
        )
    try:
        url = make_url(body).set(drivername=_DRIVERS[scheme])
    except (ArgumentError, ValueError, TypeError):
        raise DatabaseError(_INVALID_URL) from None
    backend = url.get_backend_name()
    allowed = _PARAMETERS[backend]
    # SQLAlchemy drops blank values. Check even an empty override before handing it the URL.
    params = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key not in allowed:
            if not re.fullmatch(r"[\w.-]+", key):
                raise DatabaseError(_INVALID_URL)
            names = ", ".join(allowed) or "none"
            raise DatabaseError(
                f"DATABASE_URL has the unsupported parameter '{key}'. Supported for {backend}: {names}."
            )
        if key in params or not value or "\0" in value:
            raise DatabaseError(_INVALID_URL)
        params[key] = value
    if backend == "sqlite":
        if not rest.startswith("/") or not url.database or url.database == ":memory:":
            raise DatabaseError(_INVALID_URL)
        return url
    if not url.host or not url.database:
        raise DatabaseError("DATABASE_URL must name a host and a database.")
    if (
        any(c in url.host for c in "@,[]#")
        or any(c.isspace() for c in url.host)
        or rest.partition("/")[0].endswith(":")
        or (url.port is not None and not 1 <= url.port <= 65535)
        or any(c in url.database for c in "/#@")
        or not url.database.strip()
    ):
        raise DatabaseError(_INVALID_URL)
    _server_environment(backend)
    if backend == "mysql":
        if params.setdefault("charset", "utf8mb4") != "utf8mb4":
            raise DatabaseError("DATABASE_URL sets a charset other than utf8mb4. Remove the charset parameter.")
    return url.set(port=url.port or (5432 if backend == "postgresql" else 3306), query=params)


def database_target(url: URL) -> str:
    """Show only the destination, never user info or driver parameters."""
    if url.drivername == "sqlite":
        return f"sqlite:///{url.database}"
    host = f"[{url.host}]" if ":" in url.host else url.host
    return f"{url.get_backend_name()}://{host}:{url.port}/{url.database}"


class _ConnectionFailed(DatabaseError):
    """Only transport failures are retryable, never server capability refusals."""

    def __init__(self, error: Exception):
        self.kind = type(error).__name__
        super().__init__(f"Cannot connect to the database ({self.kind}).")


def startup_url(*, read_only: bool = False) -> URL:
    url = resolve_database_url(read_only=read_only)
    if _engine is not None and "DATABASE_URL_FILE" in os.environ and _engine.url != url:
        raise DatabaseError("DATABASE_URL_FILE changed during startup. Restart ASM.")
    return url


def _check_server(cursor, backend: str) -> str:
    """Validate server capabilities before dialect initialization, without any ASM tables."""
    if backend == "postgresql":
        cursor.execute(
            "SELECT current_setting('server_version_num'), current_setting('server_version'), "
            "current_setting('server_encoding')"
        )
        number, version, encoding = cursor.fetchone()
        if int(number) < 150000:
            raise DatabaseError(f"PostgreSQL {version} is not supported. ASM needs PostgreSQL 15 or newer.")
        if encoding != "UTF8":
            raise DatabaseError(f"The PostgreSQL database uses the encoding {encoding}. ASM needs a UTF8 database.")
        return version.split()[0]

    cursor.execute("SELECT VERSION()")
    (version,) = cursor.fetchone()
    if "mariadb" in version.lower():
        raise DatabaseError(
            f"MariaDB is not supported (the server reports {version}). "
            "Use MySQL 8.4 or newer, PostgreSQL 15 or newer, or the default SQLite."
        )
    parts = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not parts or tuple(map(int, parts.groups())) < (8, 4, 0):
        raise DatabaseError(f"MySQL {version} is not supported. ASM needs MySQL 8.4 or newer.")
    cursor.execute("SELECT @@innodb_page_size")
    (page_size,) = cursor.fetchone()
    if int(page_size) < 16384:
        raise DatabaseError(f"MySQL innodb_page_size is {page_size}. ASM needs 16384 or larger.")
    return parts.group()


def _configure_server(cursor, backend: str) -> None:
    if backend == "postgresql":
        cursor.execute("SET SESSION TIME ZONE 'UTC'")
        return
    cursor.execute("SET SESSION time_zone = '+00:00'")
    cursor.execute(
        "SET SESSION sql_mode = IF(FIND_IN_SET('STRICT_TRANS_TABLES', @@sql_mode), @@sql_mode, "
        "CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'STRICT_TRANS_TABLES'))"
    )
    cursor.execute("SET SESSION innodb_lock_wait_timeout = 5")
    cursor.execute("SET SESSION lock_wait_timeout = 5")


def _connect_server(dialect, _record, args, params, *, deadline: float | None = None):
    connection, _ = _open_server(dialect, args, params, deadline, configure=True)
    return connection


def _open_server(dialect, args, params, deadline, *, configure: bool):
    # Redact at the DBAPI boundary, before the pool can log a raw TLS/driver error.
    _server_environment(dialect.name)
    connection = None
    try:
        if deadline is not None:
            remaining = max(1, int(deadline - time.monotonic()))
            requested = int(params.get("connect_timeout", 0))
            params = {**params, "connect_timeout": min(requested or remaining, remaining)}
        connection = dialect.connect(*args, **params)
        with connection.cursor() as cursor:
            version = _check_server(cursor, dialect.name)
            if configure:
                _configure_server(cursor, dialect.name)
        if configure:
            # PostgreSQL SET must survive SQLAlchemy's initial rollback.
            connection.commit()
        return connection, version
    except Exception as error:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                logger.warning("Failed to close a rejected database connection.")
        if isinstance(error, DatabaseError):
            raise
        if isinstance(error, (OSError, dialect.loaded_dbapi.OperationalError, dialect.loaded_dbapi.InterfaceError)):
            raise _ConnectionFailed(error) from None
        raise DatabaseError(f"Database connection failed ({type(error).__name__}).") from None


def _make_engine(url: URL, *, migration_deadline: float | None = None) -> Engine:
    if url.drivername == "sqlite":
        if migration_deadline is not None:
            return create_engine(url, poolclass=pool.NullPool)
        return create_engine(url, connect_args={"check_same_thread": False})
    if url.get_backend_name() == "postgresql":
        # Psycopg's DEBUG connection attempts include the raw libpq error.
        logging.getLogger("psycopg").setLevel(logging.WARNING)
    options = (
        {"poolclass": pool.NullPool}
        if migration_deadline is not None
        else {"pool_pre_ping": True, "pool_size": 5, "max_overflow": 10, "pool_recycle": 1800, "pool_timeout": 30}
    )
    try:
        engine = create_engine(
            url,
            isolation_level="READ COMMITTED",
            hide_parameters=True,
            **options,
        )
    except (ArgumentError, ValueError, TypeError):
        raise DatabaseError(_INVALID_URL) from None
    event.listen(engine, "do_connect", partial(_connect_server, deadline=migration_deadline))
    return engine


def migration_connection(*, url: URL | None = None) -> Connection:
    """Open a dedicated connection so migration PRAGMAs never reach the runtime pool."""
    url = url or startup_url()
    deadline = time.monotonic() + 30
    engine = _make_engine(url, migration_deadline=deadline)
    if engine.dialect.name == "sqlite":
        return engine.connect()
    return _retry_connection(url, deadline, engine.connect)


def _retry_connection(url: URL, deadline: float, connect):
    while True:
        try:
            return connect()
        except _ConnectionFailed as error:
            kind = error.kind
        except DatabaseError:
            raise
        except Exception as error:
            raise DatabaseError(f"Database connection failed ({type(error).__name__}).") from None
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(2, remaining))
        if time.monotonic() >= deadline:
            target = database_target(url).split("://", 1)[1]
            raise DatabaseError(f"Cannot connect to the database at {target} after 30 s ({kind}).") from None


@contextmanager
def server_reader(url: URL):
    """Use the same dialect and capability checks without session setup or reflection."""
    deadline = time.monotonic() + 30
    dialect = _make_engine(url, migration_deadline=deadline).dialect

    def connect():
        args, params = dialect.create_connect_args(url)
        return _open_server(dialect, args, params, deadline, configure=False)

    connection, version = _retry_connection(url, deadline, connect)
    with closing(connection), connection.cursor() as cursor:
        yield cursor, version


class SQLiteSnapshot:
    """One read transaction on a SQLite file that can tell whether anyone committed after it began."""

    def __init__(self, path: Path, connection: sqlite3.Connection, before: os.stat_result, cold_wal: bool, track: bool):
        self.path = path
        self.cold_wal = cold_wal
        self.cursor = connection.cursor()
        self._connection = connection
        self._before = before
        # PRAGMA data_version starts the read transaction, so the value belongs to this snapshot.
        # It changes only for commits made by other connections. An immutable file has no version.
        self._version = self._data_version() if track and not cold_wal else None

    def _data_version(self) -> int:
        return self._connection.execute("PRAGMA data_version").fetchone()[0]

    def file_changed(self) -> bool:
        """Whether a cold WAL file was opened for writing or rewritten since the snapshot."""
        try:
            after = self.path.stat()
        except OSError:
            return True
        return (
            Path(f"{self.path}-wal").exists()
            or self._before.st_ino != after.st_ino
            or self._before.st_mtime_ns != after.st_mtime_ns
            or self._before.st_size != after.st_size
        )

    def changed(self) -> bool:
        """End the snapshot and report whether the database changed since it began.

        Call it only after the last read: for a hot WAL or a DELETE journal the read transaction ends here.
        """
        if self.cold_wal:
            return self.file_changed()
        if self._version is None:
            raise RuntimeError("Snapshot opened without commit tracking")
        try:
            self._connection.commit()
            return self._data_version() != self._version
        except sqlite3.Error:
            return True


@contextmanager
def sqlite_snapshot(path: Path, *, track: bool = False) -> Generator[SQLiteSnapshot | None, None, None]:
    """Open one read-only snapshot, including committed frames of an active WAL. Yield None if no file.

    With track, the snapshot can report commits made after it began (see SQLiteSnapshot.changed).
    """
    path = path.resolve()
    try:
        before = path.stat()
    except FileNotFoundError:
        yield None
        return
    uri = path.as_uri() + "?mode=ro"
    cold_wal = False
    if Path(f"{path}-wal").exists():
        if not Path(f"{path}-shm").exists():
            raise DatabaseError(
                f"Cannot open {path} read-only (missing WAL index). Stop ASM and check file permissions."
            )
    else:
        # Even mode=ro creates -wal and -shm on a cleanly closed WAL database.
        # Only use the main file alone for that case; callers reject a concurrent change.
        with path.open("rb") as stream:
            cold_wal = stream.read(20)[18:20] == b"\x02\x02"
        if cold_wal:
            uri += "&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("BEGIN")
        yield SQLiteSnapshot(path, connection, before, cold_wal, track)


@contextmanager
def sqlite_reader(path: Path):
    """Read one snapshot for inspection. Reject a cold WAL file that changed meanwhile."""
    with sqlite_snapshot(path) as snapshot:
        if snapshot is None:
            yield None
            return
        yield snapshot.cursor
        if snapshot.cold_wal and snapshot.file_changed():
            raise DatabaseError("The SQLite database changed during inspection. Run asm db status again.")


def begin_write(session: Session | Connection) -> None:
    """Serialize writers across connections until commit or rollback."""
    dialect = (session if isinstance(session, Connection) else session.get_bind()).dialect.name
    if dialect == "sqlite":
        session.execute(text("BEGIN IMMEDIATE"))
        return
    if dialect == "postgresql":
        session.execute(text("SET LOCAL lock_timeout = '5s'"))
    versions = session.scalars(text("SELECT version_num FROM alembic_version FOR UPDATE")).all()
    if versions != [SCHEMA_HEAD]:
        raise DatabaseError("Cannot acquire the writer lock: expected exactly one schema version at head.")


def get_engine(*, for_startup: bool = False, existing: bool = False) -> Engine:
    """Lazy-initialize the module-level engine. Thread-safe via double-checked locking.

    `existing`: the caller has seen that the database exists, so locating it must not create a
    directory.
    """
    global _engine, _SessionLocal
    # Initialize with the exact URL checked before Access runs, without reopening the secret file.
    checked = startup_url(read_only=existing) if for_startup or existing else None
    if _engine is None:
        with _init_lock:
            if _engine is None:  # double-checked locking — re-check after acquiring lock
                engine = _make_engine(checked or resolve_database_url())
                _SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)
                _register_query_metrics(engine)
                _engine = engine
    return _engine


def reset_engine_for_tests() -> None:
    """Tests reload the module — wipe cached engine to honor monkeypatched env.

    Best-effort cleanup: dispose() failures are swallowed so the next test gets a fresh engine.
    """
    global _engine, _SessionLocal
    if _engine is not None:
        try:
            _engine.dispose()
        except Exception:
            pass  # best-effort cleanup in test context
    _engine = None
    _SessionLocal = None


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    """Provide a transactional scope around a series of operations."""
    get_engine()
    # Invariant: get_engine() always sets _SessionLocal; assert satisfies the type checker
    assert _SessionLocal is not None  # noqa: S101
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
