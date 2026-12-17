"""Compare the SQLite revision chain with a separate metadata-created database."""

from sqlalchemy import String, inspect, text

from another_s3_manager import database, schema


def _table_shape(inspector, table):
    def column_type(column):
        # SQLite does not enforce VARCHAR bounds and gives TEXT the same affinity.
        return "string" if isinstance(column["type"], String) else str(column["type"])

    return {
        "columns": {c["name"]: (column_type(c), c["nullable"]) for c in inspector.get_columns(table)},
        "primary_key": inspector.get_pk_constraint(table)["constrained_columns"],
        "foreign_keys": sorted(
            (fk["constrained_columns"], fk["referred_table"], fk["referred_columns"], fk["options"].get("ondelete"))
            for fk in inspector.get_foreign_keys(table)
        ),
        "unique": sorted(u["column_names"] for u in inspector.get_unique_constraints(table)),
        "indexes": sorted(
            (i["name"], i["column_names"], i["unique"], str(i.get("dialect_options", {}).get("sqlite_where", "")))
            for i in inspector.get_indexes(table)
        ),
        "checks": sorted(c["sqltext"] for c in inspector.get_check_constraints(table)),
    }


def test_sqlite_model_schema_matches_revision_chain(tmp_path, monkeypatch):
    # The autouse fixture built the runtime database from model metadata.
    models = inspect(database.get_engine())
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "alembic"))
    schema.ensure_schema()
    with database.migration_connection() as connection:
        assert connection.scalars(text("SELECT version_num FROM alembic_version")).all() == ["c180a001"]
        migrated = inspect(connection)
        tables = set(models.get_table_names())
        assert set(migrated.get_table_names()) == tables | {"alembic_version"}
        for table in sorted(tables):
            assert _table_shape(models, table) == _table_shape(migrated, table), table
