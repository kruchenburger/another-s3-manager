"""Isolate server lock behavior from the in-process grants lock."""

import multiprocessing
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from another_s3_manager import database, schema


@pytest.fixture
def engine(disposable_database):
    schema.ensure_schema()
    return disposable_database


def _second_writer(engine, started):
    with Session(engine) as session:
        session.connection()
        started.set()
        database.begin_write(session)
        session.commit()


@pytest.mark.parametrize("release", ["commit", "rollback", "disconnect"])
def test_writer_waits(engine, release):
    mysql = engine.dialect.name == "mysql"
    started = Event()
    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as first:
        database.begin_write(first)
        pid = first.scalar(text("SELECT CONNECTION_ID()" if mysql else "SELECT pg_backend_pid()"))
        second = pool.submit(_second_writer, engine, started)
        assert started.wait(5)
        time.sleep(0.25)
        assert not second.done()
        with engine.connect() as reader:
            assert reader.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "c180a001"
            if release == "disconnect":
                if mysql:
                    reader.exec_driver_sql(f"KILL CONNECTION {int(pid)}")
                else:
                    assert reader.scalar(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
            else:
                getattr(first, release)()
        try:
            second.result(timeout=3)
        finally:
            if release == "disconnect":
                first.invalidate()


def _expect_timeout(engine):
    with Session(engine) as contender:
        contender.connection()
        start = time.monotonic()
        with pytest.raises(OperationalError):
            database.begin_write(contender)
        assert 4 <= time.monotonic() - start < 9


def test_lock_timeout(engine):
    with ThreadPoolExecutor(max_workers=1) as pool, Session(engine) as first:
        database.begin_write(first)
        pool.submit(_expect_timeout, engine).result(timeout=10)


def test_metadata_timeout(engine):
    if engine.dialect.name != "mysql":
        pytest.skip("MySQL metadata locks")
    with ThreadPoolExecutor(max_workers=1) as pool, engine.connect() as holder:
        holder.exec_driver_sql("LOCK TABLES alembic_version WRITE")
        try:
            pool.submit(_expect_timeout, engine).result(timeout=10)
        finally:
            holder.exec_driver_sql("UNLOCK TABLES")


@pytest.mark.parametrize("case", ["zero", "multiple", "wrong"])
def test_invalid_head(engine, case):
    with engine.begin() as conn:
        if case == "zero":
            conn.exec_driver_sql("DELETE FROM alembic_version")
        elif case == "multiple":
            conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('extra')")
        else:
            conn.exec_driver_sql("UPDATE alembic_version SET version_num = 'wrong'")
    with Session(engine) as session, pytest.raises(database.DatabaseError, match="exactly one schema version"):
        database.begin_write(session)


@pytest.mark.parametrize("name", ["users", "alembic_version"])
def test_requires_innodb(engine, name):
    if engine.dialect.name != "mysql":
        pytest.skip("MySQL storage engine")
    with engine.begin() as conn:
        if name == "users":
            # Keep the original table as the parent of the existing foreign keys.
            conn.exec_driver_sql("RENAME TABLE users TO old_users")
            conn.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY) ENGINE=MyISAM")
        else:
            conn.exec_driver_sql("ALTER TABLE alembic_version ENGINE=MyISAM")
    with pytest.raises(schema.DatabaseStartupError) as caught:
        schema.ensure_schema()
    assert str(caught.value) == f"The table {name} uses the storage engine MyISAM. ASM needs InnoDB for every table."


def _process_writer(waiting, finished):
    from another_s3_manager.access.users import write_scope

    @event.listens_for(database.get_engine(), "before_cursor_execute")
    def capture(conn, cursor, statement, params, context, many):
        if "FOR UPDATE" in statement:
            waiting.set()

    with write_scope():
        finished.set()


def test_process_writers(engine):
    from another_s3_manager.access.users import write_scope

    ctx = multiprocessing.get_context("spawn")
    waiting, finished = ctx.Event(), ctx.Event()
    child = ctx.Process(target=_process_writer, args=(waiting, finished))
    try:
        with write_scope():
            child.start()
            assert waiting.wait(15)
            assert not finished.wait(0.3)
        assert finished.wait(5)
        child.join(10)
        assert child.exitcode == 0
    finally:
        if child.is_alive():
            child.terminate()
            child.join(5)
