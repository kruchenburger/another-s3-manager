"""Add oauth_grants: MCP apps connected through OAuth (1.8.0).

Additive only: one new table with a cascading foreign key to users. Earlier
releases (1.7.x and older at c131a001) never read it, but they refuse to start
on an unknown revision, so going back needs `asm db downgrade --to c131a001`
first (docs/database.md).

This is the first revision that runs on PostgreSQL and MySQL as well as SQLite:
every earlier revision is SQLite-only, and server databases start at c131a001.
It uses the models' bounded types so the server catalog check matches.

Downgrade drops oauth_grants and nothing else. It is irreversible for the
grants: every connected MCP app is lost and its user connects it again.
Personal MCP tokens, accounts and every other table are untouched.

MySQL commits every DDL statement on its own, so a failed upgrade can leave the
table (with some of its indexes) while the stamp is still c131a001. Nothing used
that table yet, so the upgrade drops such a leftover and starts again: running
`asm db migrate` again is safe. PostgreSQL and SQLite roll the whole step back.

The published 1.8.0 did not do that on SQLite: CREATE TABLE committed on its own
there too. The upgrade replaces the leftover of such an interrupted run when it
is empty and has exactly this shape, and refuses any other table of that name.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision = "c180a001"
down_revision = "c131a001"
branch_labels = None
depends_on = None

_timestamp = sa.DateTime(timezone=True).with_variant(mysql.DATETIME(fsp=6), "mysql")
_mysql_options = {
    "mysql_engine": "InnoDB",
    "mysql_row_format": "DYNAMIC",
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_bin",
}


def _bounded_waits():
    # A migration that waits on a lock without bound queues every later query on
    # users behind it. MySQL sessions already carry lock_wait_timeout = 60 from
    # the migration lock; SQLite has no such waits.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL lock_timeout = '60s'")
        op.execute("SET LOCAL statement_timeout = '60s'")


def _refuse_unknown_table(bind, expected):
    def shape(columns):
        return [(name, kind.compile(dialect=bind.dialect), nullable) for name, kind, nullable in columns]

    found = [(c["name"], c["type"], c["nullable"]) for c in sa.inspect(bind).get_columns("oauth_grants")]
    if (
        shape(found) != shape((c.name, c.type, c.nullable) for c in expected)
        or bind.execute(sa.text("SELECT 1 FROM oauth_grants LIMIT 1")).first() is not None
    ):
        raise RuntimeError(
            "The database has a table oauth_grants that this upgrade did not create. Restore a complete ASM backup."
        )


def upgrade():
    _bounded_waits()
    bind = op.get_bind()
    columns = [
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("auth_generation", sa.String(64), nullable=False),
        sa.Column("session_epoch", sa.Integer(), nullable=False),
        sa.Column("amr", sa.String(8), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=False),
        sa.Column("client_kind", sa.String(16), nullable=False),
        sa.Column("client_name", sa.String(100), nullable=False),
        sa.Column("redirect_host", sa.String(255), nullable=False),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("resource", sa.String(2048), nullable=False),
        sa.Column("refresh_hash", sa.String(64), nullable=False),
        sa.Column("refresh_prev_hash", sa.String(64), nullable=True),
        sa.Column("refresh_rotated_at", _timestamp, nullable=True),
        sa.Column("refresh_successor_used", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("created_at", _timestamp, nullable=False),
        sa.Column("expires_at", _timestamp, nullable=False),
        sa.Column("last_used_at", _timestamp, nullable=True),
        sa.Column("revoked_at", _timestamp, nullable=True),
        sa.Column("revoked_reason", sa.String(32), nullable=True),
    ]
    if bind.dialect.name != "postgresql" and sa.inspect(bind).has_table("oauth_grants"):
        # Leftover of an interrupted upgrade (see the module docstring); on MySQL it never holds data.
        if bind.dialect.name == "sqlite":
            _refuse_unknown_table(bind, columns)
        op.drop_table("oauth_grants")
    op.create_table("oauth_grants", *columns, sa.UniqueConstraint("refresh_hash"), **_mysql_options)
    # A new, empty table: plain CREATE INDEX blocks nothing that exists.
    op.create_index("ix_oauth_grants_user_id", "oauth_grants", ["user_id"])
    op.create_index("ix_oauth_grants_refresh_prev_hash", "oauth_grants", ["refresh_prev_hash"])
    op.create_index("ix_oauth_grants_expires_at", "oauth_grants", ["expires_at"])


def downgrade():
    _bounded_waits()
    op.drop_table("oauth_grants")
