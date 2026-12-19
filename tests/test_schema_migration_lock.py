"""Cross-process migration locking on the same disposable database."""

import multiprocessing
import time

import pytest
from sqlalchemy import inspect

from another_s3_manager import database, schema
from another_s3_manager.models import Base


def _bootstrap(barrier, result):
    from sqlalchemy import event

    created = []
    event.listen(Base.metadata, "after_create", lambda *args, **kwargs: created.append(True))
    barrier.wait(timeout=20)
    schema.ensure_schema()
    result.put(len(created))


def test_concurrent_bootstrap(disposable_database):
    ctx = multiprocessing.get_context("spawn")
    barrier, result = ctx.Barrier(2), ctx.Queue()
    starters = [ctx.Process(target=_bootstrap, args=(barrier, result)) for _ in range(2)]
    for p in starters:
        p.start()
    try:
        for p in starters:
            p.join(40)
            assert p.exitcode == 0
        assert sorted(result.get(timeout=2) for _ in starters) == [0, 1]
    finally:
        for p in starters:
            if p.is_alive():
                p.terminate()
                p.join(5)
    with disposable_database.connect() as conn:
        assert schema.schema_state(conn) == "c200a001"


def test_held_lock_times_out(disposable_database):
    with database.migration_connection() as first:
        schema._migration_lock(first, 1)
        start = time.monotonic()
        with pytest.raises(schema.DatabaseStartupError) as caught:
            schema.ensure_schema(lock_timeout=1)
        assert str(caught.value) == "Another ASM process is still migrating the database after 1 s."
        assert 0.8 <= time.monotonic() - start < 5
    assert not inspect(disposable_database).get_table_names()


def test_failure_releases_lock(disposable_database, monkeypatch):
    def fail(conn):
        raise schema.DatabaseStartupError("stop after lock")

    with monkeypatch.context() as patch:
        patch.setattr(schema, "schema_state", fail)
        with pytest.raises(schema.DatabaseStartupError, match="stop after lock"):
            schema.ensure_schema()
    schema.ensure_schema(lock_timeout=1)
    assert inspect(disposable_database).has_table("alembic_version")


@pytest.mark.parametrize("answer", [0, None], ids=["zero", "null"])
def test_get_lock_refusal(disposable_database, monkeypatch, answer):
    from sqlalchemy import Connection

    if disposable_database.dialect.name != "mysql":
        pytest.skip("MySQL GET_LOCK")
    original = Connection.scalar

    def substitute(conn, statement, *args, **kwargs):
        if str(statement).startswith("SELECT GET_LOCK('asm_schema_migration'"):
            return answer
        return original(conn, statement, *args, **kwargs)

    monkeypatch.setattr(Connection, "scalar", substitute)
    with pytest.raises(schema.DatabaseStartupError, match="still migrating the database after 60 s"):
        schema.ensure_schema()
    assert not inspect(disposable_database).get_table_names()
