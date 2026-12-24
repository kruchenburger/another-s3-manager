import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Optional, Tuple

from sqlalchemy import and_, func, or_, select, update

from another_s3_manager.access import users
from another_s3_manager.access.errors import TokenError

# Re-exported by the api_tokens compatibility shim under its historical private name.
from another_s3_manager.access.policies import MAX_READ_BYTES_CEILING as _MAX_READ_BYTES_CEILING  # noqa: F401
from another_s3_manager.access.policies import read_cap_in_range
from another_s3_manager.database import session_scope
from another_s3_manager.models import ApiToken, User

logger = logging.getLogger(__name__)

PER_USER_TOKEN_LIMIT = 10
TOKEN_PREFIX = "as3m_"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def generate_token() -> Tuple[str, str]:
    """Returns (plaintext, sha256_hex_digest). Plaintext format: as3m_<43 base64url chars>."""
    raw = secrets.token_urlsafe(32)
    plaintext = f"{TOKEN_PREFIX}{raw}"
    digest = hashlib.sha256(plaintext.encode()).hexdigest()
    return plaintext, digest


def create_token(
    user_id: Optional[int],
    name: str,
    is_read_only: bool,
    max_read_bytes: int,
    guard=None,
    config=None,
) -> Tuple[ApiToken, str]:
    """Create a new token. Returns (orm row detached from session, plaintext).

    Plaintext is returned ONLY here. Caller must persist it (response to client) immediately.
    Raises TokenError if the per-user active limit is reached.
    Raises sqlalchemy.exc.IntegrityError on duplicate ACTIVE name (translated
    by the application service). Revoked tokens don't block their name — uniqueness
    is a partial index over revoked_at IS NULL.

    The writer lock covers both the active count and the insert so concurrent
    issuers cannot take the same remaining slot. `guard(session)` rechecks the actor in
    the same transaction and returns its id, which owns the token when `user_id` is None.
    `config` is the configuration the guard's personal-token policy was read from.
    """
    with users.write_scope(config) as session:
        actor_id = guard(session) if guard is not None else None
        if user_id is None:
            user_id = actor_id
        active = session.execute(
            select(func.count(ApiToken.id)).where(and_(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)))
        ).scalar_one()
        if active >= PER_USER_TOKEN_LIMIT:
            raise TokenError(
                "token_limit", f"Token limit reached ({PER_USER_TOKEN_LIMIT}). Revoke unused tokens first."
            )
        plaintext, digest = generate_token()
        token = ApiToken(
            user_id=user_id,
            token_hash=digest,
            name=name,
            is_read_only=is_read_only,
            max_read_bytes=max_read_bytes,
        )
        session.add(token)
        session.flush()
        # Detach from session so caller can read attributes after commit
        session.expunge(token)

        from another_s3_manager.metrics import mcp_tokens_issued_total

        mcp_tokens_issued_total.inc()
        return token, plaintext


def list_tokens_for_user(user_id: int, include_revoked: bool = False) -> list[ApiToken]:
    with session_scope() as session:
        stmt = select(ApiToken).where(ApiToken.user_id == user_id)
        if not include_revoked:
            stmt = stmt.where(ApiToken.revoked_at.is_(None))
        stmt = stmt.order_by(ApiToken.created_at.desc())
        rows = session.execute(stmt).scalars().all()
        for r in rows:
            session.expunge(r)
        return list(rows)


def list_all_tokens(include_revoked: bool = False) -> list[Tuple[ApiToken, User]]:
    """Admin view: every token + its owning user."""
    with session_scope() as session:
        stmt = select(ApiToken, User).join(User, ApiToken.user_id == User.id)
        if not include_revoked:
            stmt = stmt.where(ApiToken.revoked_at.is_(None))
        stmt = stmt.order_by(ApiToken.created_at.desc())
        rows = session.execute(stmt).all()
        # Materialize attributes BEFORE expunge_all so detached access works.
        # We can't expunge token AND user separately when they share a session
        # — expunging the token via its FK relationship cascades to the user
        # in some configurations. Just expunge_all once at the end.
        result: list[Tuple[ApiToken, User]] = list(rows)
        for token, user in result:
            # Force-load the columns the caller will read after expunge.
            _ = (
                token.id,
                token.name,
                token.is_read_only,
                token.max_read_bytes,
                token.created_at,
                token.last_used_at,
                token.revoked_at,
            )
            _ = (user.id, user.username)
        session.expunge_all()
        return result


def revoke_token(token_id: int, by_user_id: Optional[int], by_is_admin: bool, guard=None) -> None:
    """Set revoked_at = now() if authorized.

    Authorization: token owner OR admin. Raises PermissionError otherwise.
    Raises TokenError if token not found.
    """
    with users.write_scope() as session:
        if guard is not None:
            by_user_id = guard(session)
        token = session.get(ApiToken, token_id)
        if token is None:
            raise TokenError("token_not_found", f"Token {token_id} not found")
        if not by_is_admin and token.user_id != by_user_id:
            raise PermissionError("Only the token owner or an admin can revoke")
        if token.revoked_at is None:
            token.revoked_at = _utcnow()

            from another_s3_manager.metrics import mcp_tokens_revoked_total

            mcp_tokens_revoked_total.inc()


def active_token_ids(session, user_id: int) -> list[int]:
    return sorted(
        session.scalars(select(ApiToken.id).where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)))
    )


def revoke_active_tokens(session, user_id: int, now: Optional[datetime] = None) -> int:
    """Revoke every active token of an account in the caller's writer transaction; how many."""
    rows = session.scalars(select(ApiToken).where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None))).all()
    now = now or _utcnow()
    for token in rows:
        token.revoked_at = now
    return len(rows)


def update_token(
    token_id: int,
    by_user_id: Optional[int],
    by_is_admin: bool,
    name: Optional[str] = None,
    is_read_only: Optional[bool] = None,
    max_read_bytes: Optional[int] = None,
    guard=None,
) -> ApiToken:
    """Update editable metadata on an active token. Owner or admin only.

    Returns the updated detached ApiToken instance.
    Raises:
        TokenError for invalid fields, a missing token or a revoked token.
        PermissionError when actor is neither owner nor admin.
        IntegrityError when name collides with another token of the same user.
    """
    if name is None and is_read_only is None and max_read_bytes is None:
        raise TokenError("no_fields", "no fields to update")

    if max_read_bytes is not None and not read_cap_in_range(max_read_bytes):
        raise TokenError("read_cap_out_of_range", "max_read_bytes out of range")

    with users.write_scope() as session:
        if guard is not None:
            by_user_id = guard(session)
        token = session.get(ApiToken, token_id)
        if token is None:
            raise TokenError("token_not_found", f"Token {token_id} not found")

        if not by_is_admin and token.user_id != by_user_id:
            raise PermissionError("Only the token owner or an admin can update")

        if token.revoked_at is not None:
            raise TokenError("token_revoked", f"Token {token_id} is revoked")

        if name is not None:
            token.name = name
        if is_read_only is not None:
            token.is_read_only = is_read_only
        if max_read_bytes is not None:
            token.max_read_bytes = max_read_bytes

        session.flush()
        # `session.refresh(token)` is REQUIRED before `expunge` — it materializes
        # every column attribute (including `user_id`, which the admin endpoint
        # reads after the session closes to look up `owner_username`). Removing
        # the refresh would re-introduce the `DetachedInstanceError` bug class
        # fixed in commit d844e2a (`list_all_tokens` shared-identity expunge).
        # Likewise: do NOT access `token.user` (the relationship) outside the
        # session — only column attributes survive expunge. Use `token.user_id`
        # and look up the User in a fresh session, like `update_account_token` does.
        session.refresh(token)
        session.expunge(token)
        return token


def find_active_token_by_hash(token_hash: str) -> Optional[ApiToken]:
    """Hot path. SELECT ... WHERE token_hash = :h AND revoked_at IS NULL."""
    with session_scope() as session:
        token = session.execute(
            select(ApiToken).where(and_(ApiToken.token_hash == token_hash, ApiToken.revoked_at.is_(None)))
        ).scalar_one_or_none()
        if token is not None:
            session.expunge(token)
        return token


def touch_last_used(token_id: int, throttle_seconds: int = 60) -> None:
    """Atomic conditional UPDATE.

    Sets last_used_at = now() only if (last_used_at IS NULL OR last_used_at < now() - throttle_seconds).
    Reduces write amplification under burst load (98% reduction at 1 req/sec sustained).
    """
    now = _utcnow()
    cutoff = now - timedelta(seconds=throttle_seconds)
    with session_scope() as session:
        session.execute(
            update(ApiToken)
            .where(
                and_(
                    ApiToken.id == token_id,
                    or_(ApiToken.last_used_at.is_(None), ApiToken.last_used_at < cutoff),
                )
            )
            .values(last_used_at=now)
        )


def count_active_tokens_for_user(user_id: int) -> int:
    with session_scope() as session:
        return session.execute(
            select(func.count(ApiToken.id)).where(and_(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)))
        ).scalar_one()


def count_active_tokens() -> int:
    """Global count of non-revoked tokens. Used by the as3m_mcp_active_tokens gauge."""
    with session_scope() as session:
        return session.execute(select(func.count(ApiToken.id)).where(ApiToken.revoked_at.is_(None))).scalar_one()


def find_active_token_with_owner(token_hash):
    """Bind the PAT and owner generation in one serialized joined snapshot.

    BEGIN IMMEDIATE also makes lazy NULL generation materialization part of the
    same lookup. No detached numeric owner id may be rebound to a later account.
    """
    from sqlalchemy.orm import joinedload

    from another_s3_manager.access import users

    with users.write_scope() as session:
        row = (
            session.execute(
                select(ApiToken, User)
                .join(User, ApiToken.user_id == User.id)
                .options(joinedload(User.roles))
                .where(ApiToken.token_hash == token_hash, ApiToken.revoked_at.is_(None))
            )
            .unique()
            .one_or_none()
        )
        if row is None:
            return None
        token, owner = row
        if owner is not None:
            users.materialize_generation(session, owner)
        snapshot = users._user_to_dict(owner) if owner is not None else None
        session.expunge(token)
        return token, snapshot
