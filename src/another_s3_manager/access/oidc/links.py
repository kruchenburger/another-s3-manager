"""SSO account links: the one home of the pending-link format and its rules (ASM-91).

A pending link (L2) is a `user_identities` row in a reserved form; nothing outside this
module reads raw identity rows:

- `subject` = "§pending:" + sha256(issuer + "\\n" + email).hexdigest() + ":" + session_epoch.
  U+00A7 is non-ASCII, and no IdP `sub` (ASCII only since 1.6.0) can ever produce or match it.
- `email_at_link` = the normalized email, shown to admins.
- `last_login_at` = the expiry; a pending row never logs in.

A pending row is valid only while the account's `session_epoch` equals the stored epoch, so a
password change, admin reset, console `--local` or Disable invalidates it.
"""

import base64
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select

from another_s3_manager.access import users
from another_s3_manager.access.errors import AccessDenied
from another_s3_manager.access.sessions import get_jwt_secret_key
from another_s3_manager.models import ApiToken, User, UserIdentity

logger = logging.getLogger("another_s3_manager.auth")

PENDING_MARKER = "§pending:"
MAX_EMAIL_LENGTH = 254
MAX_LINK_DAYS = 180
PURGE_BATCH = 100
_CONFIRM_INFO = b"asm-sso-link-confirm-v1"

PENDING_STATES = frozenset({"pending", "pending_expired", "pending_invalidated", "pending_issuer_changed"})
DEAD_PENDING_STATES = PENDING_STATES - {"pending"}
LINKED_STATES = frozenset({"linked", "linked_issuer_changed"})


def utc(value):
    """Every stored timestamp goes through here: naive values are UTC."""
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def iso(value):
    value = utc(value)
    return value.isoformat() if isinstance(value, datetime) else None


def normalize_email(value):
    """The one email rule for admin input, claims and J1; None when the address is unusable.

    ASCII only, no compatibility normalization: strip surrounding whitespace, refuse
    whitespace, control characters, more than one "@", an empty local part, a domain
    without a dot or more than 254 characters, then lowercase the whole address.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > MAX_EMAIL_LENGTH or not text.isascii():
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return None
    if text.count("@") != 1:
        return None
    local, domain = text.split("@")
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        return None
    return text.lower()


def has_reserved_marker(subject):
    return isinstance(subject, str) and subject.startswith(PENDING_MARKER)


def _email_hash(issuer, email):
    return hashlib.sha256((issuer + "\n" + email).encode("utf-8")).hexdigest()


def pending_prefix(issuer, email):
    return PENDING_MARKER + _email_hash(issuer, email) + ":"


def pending_subject(issuer, email, epoch):
    return pending_prefix(issuer, email) + str(int(epoch))


def is_pending(identity):
    return identity is not None and has_reserved_marker(identity.subject)


def pending_epoch(identity):
    """The epoch a pending row was created under, or None for a malformed row."""
    tail = identity.subject.rsplit(":", 1)[-1]
    return int(tail) if tail.isdigit() else None


def issuer_host(issuer):
    return urlsplit(issuer or "").hostname


def identity_of(session, user_id):
    """The account's single identity row (pending included); the oldest one if ever several."""
    return session.scalar(select(UserIdentity).where(UserIdentity.user_id == user_id).order_by(UserIdentity.id))


def link_state(user, identity, issuer, now):
    """The admin-facing state of one account from its row and its single identity row.

    With SSO not configured (no issuer) there is nothing to compare against, so rows are
    reported as `pending`/`linked` rather than as an issuer change.
    """
    if identity is None:
        return "none"
    issuer_changed = bool(issuer) and identity.issuer != issuer
    if is_pending(identity):
        if issuer_changed:
            return "pending_issuer_changed"
        if now >= utc(identity.last_login_at):
            return "pending_expired"
        if pending_epoch(identity) != user.session_epoch or user.is_admin or user.auth_source != "local":
            return "pending_invalidated"
        return "pending"
    if user.auth_source == "oidc":
        return "linked_issuer_changed" if issuer_changed else "linked"
    return "retained"


def projection(user, identity, issuer, now):
    """The minimal `sso_link` projection for admins; a pending expiry is never a login."""
    state = link_state(user, identity, issuer, now)
    result = {"state": state}
    if state in PENDING_STATES:
        result["email"] = identity.email_at_link
        if state == "pending_issuer_changed":
            result["issuer_host"] = issuer_host(identity.issuer)
        else:
            result["expires_at"] = iso(identity.last_login_at)
    elif state == "linked":
        result["issuer_host"] = issuer_host(identity.issuer)
        result["subject"] = identity.subject
        if identity.email_at_link:
            result["email"] = identity.email_at_link
        result["last_login_at"] = iso(identity.last_login_at)
    elif state in {"linked_issuer_changed", "retained"}:
        result["issuer_host"] = issuer_host(identity.issuer)
        result["subject"] = identity.subject
    return result


def projections_for_admin(session, issuer, now):
    """user_id -> sso_link for the admin list, from one identity query."""
    identities = {}
    for identity in session.scalars(select(UserIdentity).order_by(UserIdentity.id)):
        identities.setdefault(identity.user_id, identity)
    return {user.id: projection(user, identities.get(user.id), issuer, now) for user in session.scalars(select(User))}


def real_identity(identity, issuer):
    """A non-pending identity of the current issuer."""
    return identity is not None and not is_pending(identity) and identity.issuer == issuer


def real_identities(session, issuer, exclude_user_ids, limit):
    """SSO accounts with a real identity of `issuer`, newest SSO login first: (user, identity) pairs."""
    query = (
        select(User, UserIdentity)
        .join(UserIdentity, UserIdentity.user_id == User.id)
        .where(
            User.auth_source == "oidc",
            User.id.not_in(list(exclude_user_ids)),
            UserIdentity.issuer == issuer,
            ~UserIdentity.subject.startswith(PENDING_MARKER, autoescape=True),
        )
        .order_by(UserIdentity.last_login_at.is_(None), UserIdentity.last_login_at.desc(), User.id.desc())
        .limit(limit)
    )
    return session.execute(query).all()


def identity_summary(identity):
    """The admin-visible fields of a real identity (L1 candidates)."""
    return {"subject": identity.subject, "email": identity.email_at_link, "last_login_at": iso(identity.last_login_at)}


def move_identity(session, identity, user):
    """L1: the identity row moves to the target and keeps subject, email and last login."""
    identity.user_id = user.id
    session.flush()


def delete_identity(session, identity):
    """Cancel, remove, unlink and dead-row replacement act on the stored row by its id."""
    session.delete(identity)
    session.flush()


def active_token_ids(session, user_id):
    return sorted(
        session.scalars(select(ApiToken.id).where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None)))
    )


def revoke_active_tokens(session, user_id, now):
    tokens = session.scalars(select(ApiToken).where(ApiToken.user_id == user_id, ApiToken.revoked_at.is_(None))).all()
    for token in tokens:
        token.revoked_at = now
    return len(tokens)


def become_sso(session, user, mode, now):
    """L1 merge and L2 consumption: the account signs in with SSO only from now on.

    One epoch bump ends every web session; `auth_generation` stays. Active PATs are kept,
    or revoked when a password change was pending so clearing the flag cannot revive them.
    In sync mode the account is locked (deadline = now) until the next SSO login applies
    the mapping. Returns (revoked, kept) token counts.
    """
    revoke = bool(user.must_change_password)
    user.auth_source = "oidc"
    user.password_hash = "!"
    user.must_change_password = False
    user.session_epoch += 1
    if mode == "sync":
        user.mapping_mode_applied = "sync"
        user.sso_authz_valid_until = now
    else:
        user.mapping_mode_applied = None
        user.sso_authz_valid_until = None
    if revoke:
        return revoke_active_tokens(session, user.id, now), 0
    return 0, len(active_token_ids(session, user.id))


def purge_expired_pending(session, issuer, now, *, keep_id=None):
    """Drop at most 100 expired pending rows of this issuer."""
    query = (
        select(UserIdentity.id)
        .where(
            UserIdentity.issuer == issuer,
            UserIdentity.subject.startswith(PENDING_MARKER, autoescape=True),
            UserIdentity.last_login_at <= now,
        )
        .order_by(UserIdentity.id)
        .limit(PURGE_BATCH)
    )
    ids = [row_id for row_id in session.scalars(query) if row_id != keep_id]
    if ids:
        session.execute(
            delete(UserIdentity).where(UserIdentity.id.in_(ids)), execution_options={"synchronize_session": False}
        )


# ---------------------------------------------------------------------------
# Confirmation token (stale-request guard)
# ---------------------------------------------------------------------------


def _confirm_key():
    secret = get_jwt_secret_key().encode("utf-8")
    # HKDF-SHA256 (RFC 5869), zero salt, one 32-byte output block.
    prk = hmac.new(b"\0" * 32, secret, hashlib.sha256).digest()
    return hmac.new(prk, _CONFIRM_INFO + b"\x01", hashlib.sha256).digest()


def _user_part(session, user):
    return {
        "id": user.id,
        "auth_generation": user.auth_generation,
        "session_epoch": user.session_epoch,
        "auth_source": user.auth_source,
        "is_admin": bool(user.is_admin),
        "is_disabled": bool(user.is_disabled),
        "must_change_password": bool(user.must_change_password),
    }


def _identity_part(identity):
    if identity is None:
        return None
    return {
        "id": identity.id,
        "issuer": identity.issuer,
        "subject": identity.subject,
        "created_at": iso(identity.created_at),
        "last_login_at": iso(identity.last_login_at),
    }


def confirm_token(session, action, *, mode, issuer, target, identity, source=None, source_identity=None):
    """`v1.` + base64url(HMAC-SHA256(HKDF(JWT secret), canonical JSON)) over every confirmed fact."""
    payload = {
        "action": action,
        "mode": mode,
        "issuer": issuer,
        "target": _user_part(session, target),
        "target_pats": active_token_ids(session, target.id),
        "identity": _identity_part(identity),
    }
    if source is not None:
        payload["source"] = {
            "id": source.id,
            "auth_generation": source.auth_generation,
            "is_disabled": bool(source.is_disabled),
            "is_admin": bool(source.is_admin),
            "roles": sorted(role.role_name for role in source.roles),
            "identity": {"id": source_identity.id, "subject": source_identity.subject},
            "pats": active_token_ids(session, source.id),
        }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    digest = hmac.new(_confirm_key(), canonical, hashlib.sha256).digest()
    return "v1." + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def require_confirm(expected, submitted):
    if not isinstance(submitted, str) or not hmac.compare_digest(expected.encode(), submitted.encode()):
        raise AccessDenied(
            "LINK_STATE_CHANGED", "The account changed since this page was loaded. Reload and try again."
        )


# ---------------------------------------------------------------------------
# L2 creation
# ---------------------------------------------------------------------------


def validate_days(days):
    if type(days) is not int or not 1 <= days <= MAX_LINK_DAYS:
        raise AccessDenied("INVALID_LINK_DAYS", "The waiting period must be a whole number of days from 1 to 180.")
    return days


def validate_admin_email(value):
    email = normalize_email(value)
    if email is None:
        raise AccessDenied("INVALID_LINK_EMAIL", "Enter a valid ASCII email address.")
    return email


def drop_dead_pending_for_email(session, issuer, email, now):
    """Delete dead pending rows with this email by id; return a live one if any remains."""
    live = None
    rows = session.scalars(
        select(UserIdentity)
        .where(
            UserIdentity.issuer == issuer,
            UserIdentity.subject.startswith(pending_prefix(issuer, email), autoescape=True),
        )
        .order_by(UserIdentity.id)
    ).all()
    dropped_expired = False
    for row in rows:
        owner = session.get(User, row.user_id)
        state = link_state(owner, row, issuer, now)
        if state == "pending":
            live = row
            continue
        dropped_expired |= state == "pending_expired"
        delete_identity(session, row)
    if dropped_expired:
        purge_expired_pending(session, issuer, now)
    return live


def email_in_use(session, issuer, email):
    return (
        session.scalar(
            select(func.count())
            .select_from(UserIdentity)
            .where(
                UserIdentity.issuer == issuer,
                UserIdentity.email_at_link == email,
                ~UserIdentity.subject.startswith(PENDING_MARKER, autoescape=True),
            )
        )
        > 0
    )


def write_pending(session, user, issuer, email, days, now):
    row = UserIdentity(
        user_id=user.id,
        issuer=issuer,
        subject=pending_subject(issuer, email, user.session_epoch),
        email_at_link=email,
        created_at=now,
        last_login_at=now + timedelta(days=days),
    )
    session.add(row)
    session.flush()
    return row


# ---------------------------------------------------------------------------
# L2 consumption (called by commit_login under the writer lock)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Consumption:
    refusal: str | None = None
    identity: UserIdentity | None = None
    user: User | None = None


NO_CONSUMPTION = Consumption()


def consume_pending(session, claims, settings, result, now):
    """Bind a first verified SSO login to a live pending link, or let the login go to JIT.

    Dead rows (expired, epoch mismatch, account no longer local, account now an admin)
    are deleted and the login continues as if none existed. A disabled account, the
    last-local-admin guard and an ineligible mapping refuse the login and keep the row.
    """
    if settings.email_linking is not True or claims.get("email_verified") is not True:
        return NO_CONSUMPTION
    email = normalize_email(claims.get("email"))
    if email is None:
        return NO_CONSUMPTION
    issuer = claims["iss"]
    rows = session.scalars(
        select(UserIdentity)
        .where(
            UserIdentity.issuer == issuer,
            UserIdentity.subject.startswith(pending_prefix(issuer, email), autoescape=True),
        )
        .order_by(UserIdentity.id)
    ).all()
    live = None
    dropped_expired = False
    for row in rows:
        owner = session.get(User, row.user_id)
        expired = now >= utc(row.last_login_at)
        dead = expired or pending_epoch(row) != owner.session_epoch or owner.auth_source != "local" or owner.is_admin
        if dead:
            dropped_expired |= expired
            delete_identity(session, row)
        elif live is None:
            live = (row, owner)
    if dropped_expired:
        purge_expired_pending(session, issuer, now)
    if live is None:
        return NO_CONSUMPTION
    row, owner = live
    if owner.is_disabled:
        return Consumption(refusal="disabled")
    if owner.is_admin and users.count_enabled_local_admins(session) <= 1:
        # Unreachable while admins are never pre-linked; kept as a guard.
        return Consumption(refusal="no_access")
    if not result.eligible:
        return Consumption(refusal="no_access")
    row.subject = claims["sub"]
    row.email_at_link = email
    row.last_login_at = now
    session.flush()
    become_sso(session, owner, settings.mode, now)
    session.flush()
    logger.info("OIDC outcome=linked user=%s via=pending", owner.id)
    return Consumption(identity=row, user=owner)


def jit_email(claims):
    """J1: the normalized verified email for a new identity, else None (never refuses)."""
    if claims.get("email_verified") is not True:
        return None
    return normalize_email(claims.get("email"))


def sso_waiting_first_login(user, now):
    """An SSO account in applied sync whose access waits for the next SSO login (e.g. after a merge)."""
    if user.auth_source != "oidc" or user.mapping_mode_applied != "sync":
        return False
    deadline = utc(user.sso_authz_valid_until)
    return deadline is None or now >= deadline
