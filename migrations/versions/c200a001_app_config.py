"""Add app_config: the future home of configuration, with its upgrade origin (2.0.0).

Additive only: one new table without foreign keys. Earlier releases (1.8.x at
c180a001) never read it, but they refuse to start on an unknown revision, so
going back needs `asm db downgrade --to c180a001` first (docs/database.md).

The upgrade also writes the control row (id=0), before Alembic advances its
revision row: which kind of installation this was before the upgrade can be
seen only now. `schema.py` classifies the database first and passes the result
in the Alembic attribute `app_config_origin`. Without the attribute (plain
`alembic upgrade`, development and tests) the revision accepts only a database
without accounts and without a leftover app_config, and records the strict
origin `fresh`. It refuses everything else and names `asm db migrate`, because
it cannot tell what it would be approving.

MySQL commits every DDL statement on its own and SQLite's CREATE TABLE is not
part of the transaction either, so an interrupted upgrade can leave the table
while the stamp is still c180a001. Such a table is never dropped: `schema.py`
checks its shape and rows, this revision adds the missing control row or keeps
the recorded one, and running `asm db migrate` again is safe. PostgreSQL rolls
the whole step back.

Downgrade changes only the revision row. Dropping the table is a separate step
after the new revision is durably stored, so `asm db downgrade` owns the order
and passes the attribute `app_config_downgrade`; a plain `alembic downgrade`
is refused. The downgrade is irreversible for the recorded origin: a later
upgrade classifies the database again.
"""

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import mysql

revision = "c200a001"
down_revision = "c180a001"
branch_labels = None
depends_on = None

_timestamp = sa.DateTime(timezone=True).with_variant(mysql.DATETIME(fsp=6), "mysql")
_mysql_options = {
    "mysql_engine": "InnoDB",
    "mysql_row_format": "DYNAMIC",
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_bin",
}
_app_config = sa.table(
    "app_config",
    sa.column("id", sa.Integer),
    sa.column("generation", sa.BigInteger),
    sa.column("control", sa.Text),
    sa.column("updated_at", _timestamp),
    sa.column("updated_by", sa.String),
)


def _bounded_waits():
    # See c180a001: MySQL sessions already carry lock_wait_timeout = 60, SQLite has no such waits.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL lock_timeout = '60s'")
        op.execute("SET LOCAL statement_timeout = '60s'")


def _origin(bind, leftover):
    origin = context.config.attributes.get("app_config_origin")
    if origin is not None:
        return origin
    if leftover or bind.execute(sa.text("SELECT 1 FROM users LIMIT 1")).first() is not None:
        raise RuntimeError("This database is already in use. Stop ASM and upgrade it with: asm db migrate")
    return "fresh"


def upgrade():
    _bounded_waits()
    bind = op.get_bind()
    leftover = sa.inspect(bind).has_table("app_config")
    origin = _origin(bind, leftover)
    if not leftover:
        op.create_table(
            "app_config",
            sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
            sa.Column("generation", sa.BigInteger(), nullable=False),
            sa.Column("schema_version", sa.Integer(), nullable=True),
            sa.Column("document", sa.Text().with_variant(mysql.MEDIUMTEXT(), "mysql"), nullable=True),
            sa.Column("control", sa.Text(), nullable=True),
            sa.Column("updated_at", _timestamp, nullable=False),
            sa.Column("updated_by", sa.String(64), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("id IN (0, 1)", name="ck_app_config_id"),
            sa.CheckConstraint("generation >= 0", name="ck_app_config_generation"),
            # The explicit IS NOT NULL matters: a CHECK that evaluates to NULL passes.
            sa.CheckConstraint(
                "(id = 0 AND schema_version IS NULL AND document IS NULL AND control IS NOT NULL) OR "
                "(id = 1 AND schema_version IS NOT NULL AND schema_version = 2 AND document IS NOT NULL "
                "AND control IS NULL AND generation >= 1)",
                name="ck_app_config_shape",
            ),
            **_mysql_options,
        )
    if bind.execute(sa.select(_app_config.c.id)).first() is None:
        control = {
            "format": 1,
            "mode": "uninitialized",
            "origin": origin,
            "source": None,
            "downgrade_target": None,
        }
        bind.execute(
            _app_config.insert().values(
                id=0,
                generation=0,
                control=json.dumps(control, separators=(",", ":")),
                updated_at=datetime.now(UTC),
                updated_by="schema",
            )
        )
    if bind.dialect.name == "mysql":
        # Make the origin durable before the revision row moves.
        op.execute("COMMIT")


def downgrade():
    if not context.config.attributes.get("app_config_downgrade"):
        raise RuntimeError("Stop ASM and downgrade this database with: asm db downgrade --to c180a001")
