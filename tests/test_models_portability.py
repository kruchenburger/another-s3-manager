"""Compile the actual metadata DDL without installing server DB drivers."""

import pytest
from sqlalchemy import DateTime, Float, String, Text, create_mock_engine
from sqlalchemy.dialects import mysql

from another_s3_manager.models import AppConfig, Ban, Base


def test_storage_types_and_mysql_options():
    strings = {}
    for table in Base.metadata.tables.values():
        options = table.dialect_options["mysql"]
        assert options["engine"] == "InnoDB"
        assert options["row_format"] == "DYNAMIC"
        assert options["charset"] == "utf8mb4"
        assert options["collate"] == "utf8mb4_0900_bin"
        for col in table.columns:
            if isinstance(col.type, String) and not isinstance(col.type, Text):
                strings[str(col)] = col.type.length
            if isinstance(col.type, DateTime):
                assert col.type.timezone
                assert col.type.compile(dialect=mysql.dialect()) == "DATETIME(6)"
    assert strings == {
        "users.auth_source": 16,
        "users.auth_generation": 64,
        "users.mapping_mode_applied": 16,
        "users.username": 255,
        "users.password_hash": 255,
        "users.theme": 16,
        "users.default_role": 255,
        "users.password_set_via": 16,
        "user_roles.role_name": 255,
        "api_tokens.token_hash": 64,
        "api_tokens.name": 255,
        "user_identities.issuer": 255,
        "user_identities.subject": 255,
        "user_identities.email_at_link": 320,
        "oidc_login_transactions.state_hash": 64,
        "oauth_grants.auth_generation": 64,
        "oauth_grants.amr": 8,
        "oauth_grants.client_id": 255,
        "oauth_grants.client_kind": 16,
        "oauth_grants.client_name": 100,
        "oauth_grants.redirect_host": 255,
        "oauth_grants.scope": 32,
        "oauth_grants.resource": 2048,
        "oauth_grants.refresh_hash": 64,
        "oauth_grants.refresh_prev_hash": 64,
        "oauth_grants.revoked_reason": 32,
        "app_config.updated_by": 64,
    }
    assert isinstance(Ban.reason.type, Text)
    # The document can outgrow MySQL's 64 KiB TEXT.
    assert AppConfig.document.type.compile(dialect=mysql.dialect()) == "MEDIUMTEXT"
    assert AppConfig.generation.type.compile(dialect=mysql.dialect()) == "BIGINT"
    for column in (Ban.banned_at, Ban.banned_until):
        assert isinstance(column.type, Float)
        assert column.type.precision == 53


@pytest.mark.parametrize("dialect", ["sqlite", "postgresql", "mysql"])
def test_only_dialect_specific_active_name_index_is_emitted(dialect):
    statements = []

    def capture(ddl, *args, **kwargs):
        statements.append(str(ddl.compile(dialect=engine.dialect)))

    engine = create_mock_engine(f"{dialect}://", capture)
    # Compiling CreateIndex directly would skip the ddl_if decision.
    Base.metadata.create_all(engine, checkfirst=False)
    name = "uq_api_token_user_name_active"
    suffix = (
        "(user_id, name, (IF(revoked_at IS NULL, 1, NULL)))"
        if dialect == "mysql"
        else "(user_id, name) WHERE revoked_at IS NULL"
    )
    assert [sql for sql in statements if name in sql] == [f"CREATE UNIQUE INDEX {name} ON api_tokens {suffix}"]
