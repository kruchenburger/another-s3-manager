"""Connection-only checks against a disposable CI service. No ASM schema is needed."""

import os

import pytest

from another_s3_manager import database


def test_db_engine_sanity(monkeypatch):
    if "ASM_TEST_DATABASE_URL" not in os.environ:
        pytest.skip("No ASM_TEST_DATABASE_URL configured")
    expected = os.environ.get("ASM_TEST_EXPECT_DIALECT")
    assert expected in {"postgresql", "mysql"}
    # The autouse fixture created an isolated SQLite engine. Only this test may
    # switch to a service, and only after checking the actual driver target.
    database.reset_engine_for_tests()
    monkeypatch.setenv("DATABASE_URL", os.environ["ASM_TEST_DATABASE_URL"])
    engine = database.get_engine()
    assert engine.dialect.name == expected
    if not engine.url.database.startswith("asm_test_"):
        pytest.fail("Engine tests require an asm_test_ database")
    with engine.connect() as conn:
        assert conn.get_isolation_level() == "READ COMMITTED"
        if expected == "postgresql":
            assert conn.exec_driver_sql("SHOW TimeZone").scalar_one() == "UTC"
        else:
            zone, mode, row_wait, metadata_wait, charset = conn.exec_driver_sql(
                "SELECT @@session.time_zone, @@session.sql_mode, @@session.innodb_lock_wait_timeout, "
                "@@session.lock_wait_timeout, @@session.character_set_connection"
            ).one()
            assert zone == "+00:00"
            assert "STRICT_TRANS_TABLES" in mode.split(",")
            assert (row_wait, metadata_wait) == (5, 5)
            assert charset == "utf8mb4"
