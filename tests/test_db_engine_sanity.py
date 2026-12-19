"""Confirm the actual runtime connection and the session schema in the server job."""

import os

from another_s3_manager import database


def test_db_engine_sanity(server_schema):
    expected = os.environ.get("ASM_TEST_EXPECT_DIALECT")
    assert expected in {"postgresql", "mysql"}
    engine = database.get_engine()
    assert engine.dialect.name == expected
    assert engine.url == server_schema
    assert engine.url.database.startswith("asm_test_")
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").all() == [("c200a001",)]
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
