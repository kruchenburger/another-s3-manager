"""SQLAlchemy engine and session management.

Sync engine for SQLite. Used by users.py and migration.py.
The engine is module-level (lazy-initialized) so callers don't pass it around.
"""

import logging
import threading
import time
from contextlib import contextmanager
from typing import Generator, Optional

from sqlalchemy import Connection, Engine, create_engine, event, pool, text
from sqlalchemy.orm import Session, sessionmaker

from another_s3_manager.constants import SQLITE_JOURNAL_MODE, get_db_path

logger = logging.getLogger(__name__)

# Milliseconds SQLite will wait for a lock before raising "database is locked",
# instead of failing immediately. 5s comfortably rides out a normal write
# transaction (single-row inserts/updates take milliseconds) even with R001's
# ~40 concurrent worker threads hammering the DB, but still surfaces a genuinely
# stuck/deadlocked connection as a request-scoped error within a few seconds
# rather than hanging indefinitely.
_BUSY_TIMEOUT_MS = 5000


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


def resolve_database_url() -> str:
    """Resolve the current data directory for both runtime and migrations."""
    return f"sqlite:///{get_db_path()}"


def migration_connection() -> Connection:
    """Open a dedicated connection so migration PRAGMAs never reach the runtime pool."""
    return create_engine(resolve_database_url(), poolclass=pool.NullPool).connect()


def begin_write(session: Session) -> None:
    """Acquire the SQLite writer lock before the transaction's first read."""
    session.execute(text("BEGIN IMMEDIATE"))


def get_engine() -> Engine:
    """Lazy-initialize the module-level engine. Thread-safe via double-checked locking."""
    global _engine, _SessionLocal
    if _engine is None:
        with _init_lock:
            if _engine is None:  # double-checked locking — re-check after acquiring lock
                # check_same_thread=False — FastAPI sync deps run in a threadpool
                _engine = create_engine(
                    resolve_database_url(),
                    connect_args={"check_same_thread": False},
                    future=True,
                )
                _SessionLocal = sessionmaker(bind=_engine, autocommit=False, autoflush=False, future=True)
                _register_query_metrics(_engine)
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
    get_engine()  # ensure _SessionLocal is initialized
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
