"""ORM models for users, grants, bans, tokens, identities, the login ledger, OAuth grants and app_config."""

import secrets
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_auth_generation() -> str:
    return secrets.token_urlsafe(32)


def _utcnow() -> datetime:
    return datetime.now(UTC)


_timestamp = DateTime(timezone=True).with_variant(mysql.DATETIME(fsp=6), "mysql")
# Exact, case-sensitive names including trailing spaces. DYNAMIC fits the composite identity key.
_mysql_options = {
    "mysql_engine": "InnoDB",
    "mysql_row_format": "DYNAMIC",
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_bin",
}


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("mapping_mode_applied IN ('sync', 'initial')", name="ck_users_mapping_mode"),
        _mysql_options,
    )

    auth_source: Mapped[str] = mapped_column(String(16), nullable=False, default="local", server_default="local")
    is_disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    auth_generation: Mapped[str | None] = mapped_column(String(64), nullable=True, default=new_auth_generation)
    session_epoch: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    sso_authz_valid_until: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    mapping_mode_applied: Mapped[str | None] = mapped_column(String(16), nullable=True)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    theme: Mapped[str] = mapped_column(String(16), nullable=False, default="auto")
    default_role: Mapped[str | None] = mapped_column(String(255), nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    # Who last wrote password_hash: "env" | "ui" | "cli" | "unknown".
    # The ORM default is "ui" — the SAFE value: any code path that creates a user
    # without thinking about provenance must NOT be env-governed. The seed and the
    # CLI override it explicitly. server_default="unknown" only ever applies to the
    # rows backfilled by the migration (existing deployments), never to ORM inserts.
    password_set_via: Mapped[str] = mapped_column(String(16), nullable=False, default="ui", server_default="unknown")
    created_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow, onupdate=_utcnow)

    roles: Mapped[list["UserRole"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )
    bans: Mapped[list["Ban"]] = relationship(back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    api_tokens: Mapped[list["ApiToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_name", name="uq_user_role"), _mysql_options)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role_name: Mapped[str] = mapped_column(String(255), nullable=False)

    user: Mapped["User"] = relationship(back_populates="roles")


class Ban(Base):
    __tablename__ = "bans"
    __table_args__ = _mysql_options

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    banned_until: Mapped[float] = mapped_column(Float(53), nullable=False)
    banned_at: Mapped[float] = mapped_column(Float(53), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="bans")


class ApiToken(Base):
    __tablename__ = "api_tokens"
    __table_args__ = (
        # Uniqueness among ACTIVE tokens only. Revoke is a soft delete
        # (revoked_at set) and revoked tokens are hidden from every listing,
        # so an absolute UNIQUE(user_id, name) made a revoked token block its
        # own name forever — a 409 for a token the user can't see. The
        # partial index allows any number of revoked namesakes but at most
        # one active token per (user, name).
        Index(
            "uq_api_token_user_name_active",
            "user_id",
            "name",
            unique=True,
            sqlite_where=text("revoked_at IS NULL"),
            postgresql_where=text("revoked_at IS NULL"),
        ).ddl_if(dialect=("sqlite", "postgresql")),
        # NULL key parts allow any number of revoked namesakes on MySQL.
        Index(
            "uq_api_token_user_name_active",
            "user_id",
            "name",
            text("(IF(revoked_at IS NULL, 1, NULL))"),
            unique=True,
        ).ddl_if(dialect="mysql"),
        CheckConstraint(
            "max_read_bytes > 0 AND max_read_bytes <= 10485760",
            name="ck_api_token_max_read_bytes_range",
        ),
        _mysql_options,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    is_read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="1")
    max_read_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=1048576, server_default="1048576")

    user: Mapped["User"] = relationship(back_populates="api_tokens")


class UserIdentity(Base):
    __tablename__ = "user_identities"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_identity_issuer_subject"),
        UniqueConstraint("user_id", "issuer", name="uq_identity_user_issuer"),
        _mysql_options,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    issuer: Mapped[str] = mapped_column(String(255), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    email_at_link: Mapped[str | None] = mapped_column(String(320), nullable=True)
    created_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)


class OidcLoginTransaction(Base):
    __tablename__ = "oidc_login_transactions"
    __table_args__ = _mysql_options

    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)


class OAuthGrant(Base):
    """One MCP app a user connected through OAuth (1.8.0, revision c180a001).

    Access owns every read and write. Refresh tokens are stored only as SHA-256
    hex digests of the full token string; access tokens are never stored.
    """

    __tablename__ = "oauth_grants"
    __table_args__ = _mysql_options

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    auth_generation: Mapped[str] = mapped_column(String(64), nullable=False)
    session_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    amr: Mapped[str] = mapped_column(String(8), nullable=False)  # pwd | oidc
    client_id: Mapped[str] = mapped_column(String(255), nullable=False)
    client_kind: Mapped[str] = mapped_column(String(16), nullable=False)  # known | unknown | configured
    client_name: Mapped[str] = mapped_column(String(100), nullable=False)
    redirect_host: Mapped[str] = mapped_column(String(255), nullable=False)  # display only
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    resource: Mapped[str] = mapped_column(String(2048), nullable=False)
    refresh_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    refresh_prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    refresh_rotated_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    refresh_successor_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, index=True)
    last_used_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(_timestamp, nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)


class AppConfig(Base):
    """Configuration storage (revision c200a001): a control row id=0 and, later, one document row id=1.

    The control row says how the schema got here (`control_record.py` owns its format).
    `configuration/service.py` is the one writer of the document and of both generations. Nothing
    stores a document at runtime yet: config.json is the only configuration authority.
    """

    __tablename__ = "app_config"
    __table_args__ = (
        CheckConstraint("id IN (0, 1)", name="ck_app_config_id"),
        CheckConstraint("generation >= 0", name="ck_app_config_generation"),
        # The explicit IS NOT NULL matters: a CHECK that evaluates to NULL passes.
        CheckConstraint(
            "(id = 0 AND schema_version IS NULL AND document IS NULL AND control IS NOT NULL) OR "
            "(id = 1 AND schema_version IS NOT NULL AND schema_version = 2 AND document IS NOT NULL "
            "AND control IS NULL AND generation >= 1)",
            name="ck_app_config_shape",
        ),
        _mysql_options,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    generation: Mapped[int] = mapped_column(BigInteger, nullable=False)
    schema_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    document: Mapped[str | None] = mapped_column(Text().with_variant(mysql.MEDIUMTEXT(), "mysql"), nullable=True)
    control: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(_timestamp, nullable=False, default=_utcnow)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
