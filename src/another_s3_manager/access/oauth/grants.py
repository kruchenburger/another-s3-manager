"""Grant lifecycle: the one validity check (spec 6.4), insertion with the limit and the inline
purge (6.5), refresh rotation (6.3), revocation and the per-use projection.

Every read and write of `oauth_grants` lives here. Config is read by the caller before the
writer transaction (config lock before database writer lock), and confirmed inside it.
"""

import logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.orm import selectinload

from another_s3_manager.access import users
from another_s3_manager.access.errors import AuthenticationError
from another_s3_manager.access.policies import DEFAULT_TOKEN_READ_BYTES
from another_s3_manager.database import session_scope
from another_s3_manager.models import OAuthGrant, User

from . import clients
from .settings import OAuthSettings, available

logger = logging.getLogger("another_s3_manager.oauth")

MAX_LIVE_GRANTS_PER_USER = 20
PURGE_BATCH = 100
PURGE_AFTER = timedelta(days=30)
CONCURRENT_REFRESH_WINDOW = timedelta(seconds=30)
LAST_USED_THROTTLE = timedelta(seconds=60)
# Conditions 1 and 3 refuse without revoking: re-enabling OAuth or restoring PUBLIC_URL
# brings the grants back. Every other refusal revokes with its reason.
KEEP_ON_REFUSAL = frozenset({"oauth_disabled", "resource_changed", "revoked"})


@dataclass(frozen=True)
class GrantFacts:
    """What the check reads from a grant; the decision builds one before any row exists."""

    user_id: int
    auth_generation: str
    session_epoch: int
    amr: str
    client_id: str
    client_kind: str
    resource: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class GrantToken:
    """The per-use projection tools read, shaped like a PAT row (spec 6.4 "Projection")."""

    id: int
    is_read_only: bool
    max_read_bytes: int = DEFAULT_TOKEN_READ_BYTES
    kind: str = "oauth"


class GrantRefused(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def utc(value: datetime | None) -> datetime | None:
    """Database timestamps may come back naive (SQLite); they are always UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def to_microseconds(value: datetime) -> int:
    value = utc(value)
    return int(value.timestamp()) * 1_000_000 + value.microsecond


def facts(row: OAuthGrant) -> GrantFacts:
    return GrantFacts(
        row.user_id,
        row.auth_generation,
        row.session_epoch,
        row.amr,
        row.client_id,
        row.client_kind,
        row.resource,
        utc(row.created_at),
        utc(row.expires_at),
        utc(row.revoked_at),
    )


def effective_expiry(grant: GrantFacts, settings: OAuthSettings) -> datetime:
    """A lowered grant_days takes effect at once: min(stored expiry, created_at + current days)."""
    return min(utc(grant.expires_at), utc(grant.created_at) + timedelta(days=settings.grant_days))


def check(grant: GrantFacts, user: dict | None, settings: OAuthSettings, config: dict, now: datetime) -> str | None:
    """The one validity check (spec 6.4): None, or the refusal reason.

    Runs on every /mcp use, on refresh, at code redemption and at the decision. `user`
    must be a trusted snapshot read in the caller's transaction (or freshly loaded).
    """
    from another_s3_manager.access import service
    from another_s3_manager.access.oidc.settings import oidc_settings

    if not available(settings, config):  # 1
        return "oauth_disabled"
    if grant.revoked_at is not None:
        return "revoked"
    if now >= effective_expiry(grant, settings):  # 2
        return "expired"
    if grant.resource != settings.resource:  # 3
        return "resource_changed"
    if user is None:
        return "account"
    try:  # 4
        service.principal_for(user["id"], expected_identity=(grant.user_id, grant.auth_generation), _snapshot=user)
    except AuthenticationError as error:
        if error.code == "SSO_AUTHZ_EXPIRED":
            return _sso_freshness_reason(grant, user, settings)
        return "account"
    if user["session_epoch"] != grant.session_epoch:  # 5
        return "session_epoch"
    try:  # 6
        service.require_password_current(user)
    except AuthenticationError:
        return "password_change_required"
    if grant.amr == "pwd" and not service.local_login_allowed(user, oidc_settings(config).local_login):  # 7
        return "local_login"
    if not clients.still_allowed(grant.client_id, grant.client_kind, settings):  # 8
        return "client_policy"
    if user.get("is_admin") is True and not settings.allow_admin_accounts:  # 9
        return "admin_policy"
    return None


def _sso_freshness_reason(grant: GrantFacts, user: dict, settings: OAuthSettings) -> str:
    """An expired SSO sync window ends the grant (condition 4) under its own reason.

    The window is the web sign-in plus the session freshness, and the approval comes up to
    `recent_sign_in_minutes` after that sign-in, so the window can close just before the
    grant's own expiry: that is reported as `expired`, the natural end, not as a sync change.
    """
    deadline = utc(user.get("sso_authz_valid_until"))
    natural_end = effective_expiry(grant, settings) - timedelta(minutes=settings.recent_sign_in_minutes)
    if isinstance(deadline, datetime) and deadline >= natural_end:
        return "expired"
    return "sso_freshness"


def _user_snapshot(session, user_id: int) -> dict | None:
    row = session.execute(select(User).options(selectinload(User.roles)).where(User.id == user_id)).scalar_one_or_none()
    return users._user_to_dict(users.materialize_generation(session, row)) if row is not None else None


def _revoke(row: OAuthGrant, reason: str, now: datetime) -> None:
    if row.revoked_at is None:
        row.revoked_at = now
        row.revoked_reason = reason[:32]


def _read_user(session, user_id: int) -> tuple[dict | None, bool]:
    """A fresh user snapshot without the writer lock: (snapshot, usable).

    A legacy row without an account generation needs the writer (materialize_generation
    writes), so it is reported unusable and the caller takes the locked path.
    """
    row = session.execute(select(User).options(selectinload(User.roles)).where(User.id == user_id)).scalar_one_or_none()
    if row is None:
        return None, True
    if row.auth_generation is None:
        return None, False
    return users._user_to_dict(row), True


def _live(now: datetime, settings: OAuthSettings):
    """Grants that count toward the limit: not revoked and not past their effective expiry."""
    return and_(
        OAuthGrant.revoked_at.is_(None),
        OAuthGrant.expires_at > now,
        OAuthGrant.created_at > now - timedelta(days=settings.grant_days),
    )


def count_live(user_id: int, now: datetime, settings: OAuthSettings) -> int:
    with session_scope() as session:
        return session.scalar(
            select(func.count(OAuthGrant.id)).where(OAuthGrant.user_id == user_id, _live(now, settings))
        )


def _purge(session, now: datetime) -> None:
    """Inline purge inside the writer transaction (no background loop, C5)."""
    cutoff = now - PURGE_AFTER
    stale = session.scalars(
        select(OAuthGrant.id)
        .where(
            or_(OAuthGrant.revoked_at < cutoff, and_(OAuthGrant.revoked_at.is_(None), OAuthGrant.expires_at < cutoff))
        )
        .limit(PURGE_BATCH)
    ).all()
    if stale:
        session.execute(delete(OAuthGrant).where(OAuthGrant.id.in_(stale)))


@dataclass(frozen=True)
class NewGrant:
    facts: GrantFacts
    client_name: str
    redirect_host: str
    scope: str
    refresh_hash: str


def insert(new: NewGrant, settings: OAuthSettings, config: dict, now: datetime) -> int:
    """Re-check the account in the writer transaction, enforce the limit, purge, insert. Returns the id."""
    with users.write_scope() as session:
        users.confirm_configuration(session, config)
        user = _user_snapshot(session, new.facts.user_id)
        reason = check(new.facts, user, settings, config, now)
        if reason is None:
            live = session.scalar(
                select(func.count(OAuthGrant.id)).where(OAuthGrant.user_id == new.facts.user_id, _live(now, settings))
            )
            if live >= MAX_LIVE_GRANTS_PER_USER:
                reason = "grant_limit"
        if reason is not None:
            raise GrantRefused(reason)
        _purge(session, now)
        row = OAuthGrant(
            user_id=new.facts.user_id,
            auth_generation=new.facts.auth_generation,
            session_epoch=new.facts.session_epoch,
            amr=new.facts.amr,
            client_id=new.facts.client_id,
            client_kind=new.facts.client_kind,
            client_name=new.client_name,
            redirect_host=new.redirect_host[:255],
            scope=new.scope,
            resource=new.facts.resource,
            refresh_hash=new.refresh_hash,
            created_at=now,
            expires_at=new.facts.expires_at,
        )
        session.add(row)
        session.flush()
        return row.id


def revoke(grant_id: int, reason: str, now: datetime, *, config: dict | None = None) -> bool:
    """Revoke one grant; True when this call revoked it.

    With `config` the reason was decided on that configuration, which must still be current:
    a policy the operator has just relaxed must not end a grant for good.
    """
    with users.write_scope() as session:
        users.confirm_configuration(session, config)
        row = session.get(OAuthGrant, grant_id)
        if row is None or row.revoked_at is not None:
            return False
        _revoke(row, reason, now)
        return True


@dataclass(frozen=True)
class Use:
    """A successful /mcp use: the projection plus what the adapter and logs need."""

    token: GrantToken
    user: dict
    client_kind: str
    client_id: str
    amr: str


def use(grant_id: int, issued_at_us: int, settings: OAuthSettings, config: dict, now: datetime) -> Use:
    """Load the grant on every use (revocation is instant), check it, mark the successor used.

    No writer lock on the common path: one read, the check, and at most one conditional
    UPDATE (a minute's `last_used_at`, or the first use after a rotation). A revocation
    committed during the read counts as one that arrived just after this request, as on
    the PAT path. Raises GrantRefused; a revoking refusal is committed before it leaves.
    """
    with session_scope() as session:
        row = session.get(OAuthGrant, grant_id)
        if row is None:
            raise GrantRefused("unknown_grant")
        user, usable = _read_user(session, row.user_id)
        grant = facts(row)
        seen_rotated_at = row.refresh_rotated_at
        successor_used = row.refresh_successor_used
        last_used = utc(row.last_used_at)
        result = Use(
            GrantToken(row.id, "mcp:write" not in row.scope.split()), user, row.client_kind, row.client_id, row.amr
        )
    if not usable:
        # Outside the read transaction: never hold a reader while waiting for the writer.
        return _use_locked(grant_id, issued_at_us, settings, config, now)
    refusal = check(grant, user, settings, config, now)
    if refusal is not None:
        if refusal not in KEEP_ON_REFUSAL:
            revoke(grant_id, refusal, now, config=config)
        raise GrantRefused(refusal)
    mark_successor = (
        seen_rotated_at is not None and not successor_used and issued_at_us >= to_microseconds(seen_rotated_at)
    )
    touch = last_used is None or last_used < now - LAST_USED_THROTTLE
    if mark_successor or touch:
        _record_use(grant_id, seen_rotated_at if mark_successor else None, touch, now)
    return result


def _record_use(grant_id: int, seen_rotated_at, touch: bool, now: datetime) -> None:
    """Conditional UPDATEs without the writer lock (like the PAT `touch_last_used`).

    The successor flag is set only while `refresh_rotated_at` is still the value this
    request read: a rotation committed in between gets a fresh successor, which an older
    generation's access token must never mark as used.
    """
    with session_scope() as session:
        if seen_rotated_at is not None:
            session.execute(
                update(OAuthGrant)
                .where(
                    OAuthGrant.id == grant_id,
                    OAuthGrant.revoked_at.is_(None),
                    OAuthGrant.refresh_rotated_at == seen_rotated_at,
                )
                .values(refresh_successor_used=True),
                execution_options={"synchronize_session": False},
            )
        if touch:
            session.execute(
                update(OAuthGrant)
                .where(
                    OAuthGrant.id == grant_id,
                    or_(OAuthGrant.last_used_at.is_(None), OAuthGrant.last_used_at < now - LAST_USED_THROTTLE),
                )
                .values(last_used_at=now),
                execution_options={"synchronize_session": False},
            )


def _use_locked(grant_id: int, issued_at_us: int, settings: OAuthSettings, config: dict, now: datetime) -> Use:
    """The serialized path for an account row that still needs its generation materialized."""
    refusal = None
    with users.write_scope() as session:
        users.confirm_configuration(session, config)
        row = session.get(OAuthGrant, grant_id)
        if row is None:
            refusal = "unknown_grant"
        else:
            user = _user_snapshot(session, row.user_id)
            refusal = check(facts(row), user, settings, config, now)
            if refusal is not None and refusal not in KEEP_ON_REFUSAL:
                _revoke(row, refusal, now)
            if refusal is None:
                rotated = row.refresh_rotated_at
                if rotated is not None and not row.refresh_successor_used and issued_at_us >= to_microseconds(rotated):
                    row.refresh_successor_used = True
                last = utc(row.last_used_at)
                if last is None or last < now - LAST_USED_THROTTLE:
                    row.last_used_at = now
                result = Use(
                    GrantToken(row.id, "mcp:write" not in row.scope.split()),
                    user,
                    row.client_kind,
                    row.client_id,
                    row.amr,
                )
    if refusal is not None:
        raise GrantRefused(refusal)
    return result


@dataclass(frozen=True)
class Rotation:
    grant_id: int
    scope: str
    issued_at: datetime
    client_kind: str
    user_id: int
    amr: str


def rotate(
    presented_hash: str,
    client_id: str,
    scope: str | None,
    new_hash: str,
    settings: OAuthSettings,
    config: dict,
    now: datetime,
) -> Rotation:
    """One conditional rotation (spec 6.3). Raises GrantRefused with a reason.

    The previous token within 30 s of a rotation whose successor is still unused answers
    `concurrent` without revoking and without issuing anything; any other previous-token
    presentation is reuse and revokes the grant.
    """
    # An unknown token never takes the writer lock (anonymous endpoint, S6).
    if find_by_refresh(presented_hash) is None:
        raise GrantRefused("unknown_refresh_token")
    refusal = None
    with users.write_scope() as session:
        users.confirm_configuration(session, config)
        row = session.execute(select(OAuthGrant).where(OAuthGrant.refresh_hash == presented_hash)).scalar_one_or_none()
        if row is None:
            previous = session.execute(
                select(OAuthGrant).where(OAuthGrant.refresh_prev_hash == presented_hash)
            ).scalar_one_or_none()
            if previous is None:
                refusal = "unknown_refresh_token"
            elif previous.revoked_at is not None:
                refusal = "revoked"
            elif (
                previous.refresh_rotated_at is not None
                and now - utc(previous.refresh_rotated_at) <= CONCURRENT_REFRESH_WINDOW
                and not previous.refresh_successor_used
            ):
                refusal = "concurrent"
            else:
                _revoke(previous, "refresh_reuse", now)
                refusal = "refresh_reuse"
                logger.warning(
                    "mcp_oauth refresh token reuse",
                    extra={
                        "event": "reuse",
                        "result": "revoked",
                        "grant_id": previous.id,
                        "user_id": previous.user_id,
                        "client_kind": previous.client_kind,
                        "client_host": clients.label_host(previous.client_id, previous.client_kind),
                        "reason": "refresh_reuse",
                    },
                )
        elif row.client_id != client_id:
            refusal = "client_mismatch"
        else:
            user = _user_snapshot(session, row.user_id)
            refusal = check(facts(row), user, settings, config, now)
            if refusal is not None and refusal not in KEEP_ON_REFUSAL:
                _revoke(row, refusal, now)
            elif refusal is None:
                granted = row.scope.split()
                if scope is not None:
                    # The intersection with the asked scope: a client resending its original wider
                    # request after a read-only consent keeps working. Narrowing is for good (the
                    # access token carries no scope); an empty intersection is refused.
                    asked = scope.split()
                    granted = [item for item in granted if item in asked]
                    if not granted:
                        refusal = "invalid_scope"
                if refusal is None:
                    row.scope = " ".join(granted)
                    row.refresh_prev_hash = row.refresh_hash
                    row.refresh_hash = new_hash
                    row.refresh_rotated_at = now
                    row.refresh_successor_used = False
                    result = Rotation(row.id, row.scope, now, row.client_kind, row.user_id, row.amr)
    if refusal is not None:
        raise GrantRefused(refusal)
    return result


def find_by_refresh(presented_hash: str) -> int | None:
    """The grant a current or previous refresh token belongs to; a read without the writer lock."""
    with session_scope() as session:
        return session.scalar(
            select(OAuthGrant.id).where(
                or_(OAuthGrant.refresh_hash == presented_hash, OAuthGrant.refresh_prev_hash == presented_hash)
            )
        )


def client_of(grant_id: int) -> str | None:
    with session_scope() as session:
        return session.scalar(select(OAuthGrant.client_id).where(OAuthGrant.id == grant_id))


def _as_if_available(grant: GrantFacts, settings: OAuthSettings, config: dict) -> tuple[OAuthSettings, dict]:
    """Settings and config with OAuth and MCP turned on and the grant's own resource."""
    public_url = grant.resource.removesuffix("/mcp")
    return replace(settings, enabled=True, public_url=public_url), {**config, "mcp_enabled": True}


def _paused_reason(config: dict) -> str:
    return "mcp_disabled" if not config.get("mcp_enabled", True) else "oauth_disabled"


def list_for_user(user_id: int, settings: OAuthSettings, config: dict, now: datetime) -> list[dict]:
    """The user's connected apps; revoked and expired rows included.

    Order: the ones that can still be used (active, paused) first, then the rest; newest
    connected first in each group, so a fresh connection is on top before its first use.

    `status` and `expires_at` are the effective state (spec 3.8, 6.4), from the same check
    every use runs, without revoking anything: `active`, `paused` (OAuth or MCP is turned
    off, `ended_reason` says which; the grant passes every other condition, so it works
    again if it is turned back on before it expires),
    `expired` (its time ran out, including a lowered `grant_days`) or `ended` with
    `ended_reason` (a stored revocation, or a condition the next use would refuse, such as
    a bumped session epoch or a policy). Paused and active rows can be disconnected.
    """
    with session_scope() as session:
        rows = session.scalars(select(OAuthGrant).where(OAuthGrant.user_id == user_id)).all()
        user, usable = _read_user(session, user_id)
        items = []
        for row in rows:
            grant = facts(row)
            if row.revoked_at is not None:
                status, reason = "ended", row.revoked_reason
            else:
                # A legacy row without a generation is checked as "no account": the next use
                # materializes a fresh random generation, which can never match the one this
                # grant was bound to, so the use refuses it with `account` (after the same
                # earlier conditions). Reading must not write, so no materialization here.
                snapshot = user if usable else None
                refusal = check(grant, snapshot, settings, config, now)
                paused = refusal == "oauth_disabled"
                if paused:
                    # Paused only if it would work again once OAuth and MCP are back on:
                    # run the same check with the availability gate (and the resource,
                    # which is unknown while off) lifted, and report its real outcome.
                    refusal = check(grant, snapshot, *_as_if_available(grant, settings, config), now)
                if refusal is None:
                    status, reason = ("paused", _paused_reason(config)) if paused else ("active", None)
                elif refusal == "expired":
                    status, reason = "expired", None
                else:
                    status, reason = "ended", refusal
            items.append(
                {
                    "id": row.id,
                    "client_name": row.client_name,
                    "client_kind": row.client_kind,
                    "client_host": clients.label_host(row.client_id, row.client_kind),
                    "redirect_host": row.redirect_host,
                    "access": "read_write" if "mcp:write" in row.scope.split() else "read_only",
                    "created_at": utc(row.created_at),
                    "last_used_at": utc(row.last_used_at),
                    "expires_at": effective_expiry(grant, settings),
                    "revoked_at": utc(row.revoked_at),
                    "revoked_reason": row.revoked_reason,
                    "status": status,
                    "ended_reason": reason,
                }
            )
    return sorted(
        items,
        key=lambda item: (item["status"] in ("active", "paused"), item["created_at"], item["id"]),
        reverse=True,
    )


def disconnect(user_id: int, grant_id: int, now: datetime) -> bool:
    """Revoke one of the user's own grants; False when it is not theirs or does not exist."""
    with users.write_scope() as session:
        row = session.get(OAuthGrant, grant_id)
        if row is None or row.user_id != user_id:
            return False
        _revoke(row, "disconnected", now)
        return True
