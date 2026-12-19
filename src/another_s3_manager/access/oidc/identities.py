"""Atomic identity provisioning and accepted-login persistence."""

import re
import unicodedata
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from another_s3_manager.access import users
from another_s3_manager.access.errors import AuthenticationError
from another_s3_manager.access.principal import Principal
from another_s3_manager.access.sessions import issue_session
from another_s3_manager.database import session_scope
from another_s3_manager.models import User, UserIdentity, UserRole

from . import links
from .mapping import VERIFIED_EMAIL_CLAIMS, claim_at, evaluate_mapping, verified_email

RESERVED_USERNAMES = frozenset({"admin"})


def normalized_username(value):
    text = unicodedata.normalize("NFKC", value).strip().lower() if isinstance(value, str) else ""
    name = re.sub(r"[^a-z0-9._@-]", "-", text)[:64]
    # Empty, dot-only or dot-leading names collapse as URL path segments in the admin UI.
    return "sso-user" if not name or name.startswith(".") else name


def login_snapshot(issuer, subject):
    identity = find_identity(issuer, subject)
    if identity is None:
        return None
    return users.get_user_by_id(identity["user_id"])


def commit_login(claims, config, settings, expected, seed_hash=None, *, now=None):
    """Commit acceptance or denial under caller-held publication coordination.

    Order (spec 11.6): reserved marker refused before any lookup; the identity lookup and
    snapshot checks; pending consumption (only with no identity and no snapshot); JIT.
    """
    result = evaluate_mapping(claims, config)
    if links.has_reserved_marker(claims.get("sub")):
        return None, "no_access", result
    refusal = None
    token = None
    with users.write_scope() as session:
        users.confirm_configuration(session, config)
        # Time checks run after the writer lock is taken.
        now = now or datetime.now(UTC)
        identity = session.scalar(
            select(UserIdentity).where(UserIdentity.issuer == claims["iss"], UserIdentity.subject == claims["sub"])
        )
        row = session.get(User, identity.user_id) if identity else None
        if row is not None:
            if row.is_disabled:
                return None, "disabled", result
            if row.auth_source != "oidc":
                return None, "no_access", result
            if expected is not None and (row.id, row.auth_generation, row.session_epoch) != (
                expected["id"],
                expected["auth_generation"],
                expected["session_epoch"],
            ):
                return None, "expired", result
        elif expected is not None:
            return None, "expired", result
        consumed = False
        if row is None:
            consumption = links.consume_pending(session, claims, settings, result, now)
            if consumption.refusal:
                return None, consumption.refusal, result
            if consumption.user is not None:
                identity, row, consumed = consumption.identity, consumption.user, True
        if not result.eligible:
            if row is not None:
                if settings.mode == "sync":
                    row.roles.clear()
                    row.is_admin = False
                    row.default_role = users._reconcile_default_role(row.default_role, [])
                    row.sso_authz_valid_until = now
                row.session_epoch += 1
            refusal = "no_access"
        else:
            creating = row is None
            if creating:
                if seed_hash is not None and session.scalar(select(User.id).limit(1)) is None:
                    # Hashing happened before publication/SQLite locks were acquired.
                    session.add(
                        User(
                            username="admin",
                            password_hash=seed_hash,
                            is_admin=True,
                            password_set_via="env",
                            must_change_password=False,
                        )
                    )
                    session.flush()
                verified = verified_email(claims)
                candidates = (
                    None
                    if settings.username_claim in VERIFIED_EMAIL_CLAIMS and not verified
                    else claim_at(claims, settings.username_claim),
                    claims.get("email") if verified else None,
                    claims["sub"],
                )
                value = next(
                    (candidate for candidate in candidates if isinstance(candidate, str) and candidate.strip()),
                    "sso-user",
                )
                base = normalized_username(value)
                # The reserved break-glass name is never taken by a JIT account, even
                # after the local admin was renamed or deleted.
                for attempt in range(1 if base in RESERVED_USERNAMES else 0, 11):
                    suffix = "" if attempt == 0 else "-sso" if attempt == 1 else f"-sso-{attempt}"
                    username = base[: 64 - len(suffix)] + suffix
                    if session.scalar(select(User.id).where(func.lower(User.username) == username)) is not None:
                        continue
                    try:
                        with session.begin_nested():
                            row = User(
                                username=username,
                                password_hash="!",
                                auth_source="oidc",
                                must_change_password=False,
                                is_admin=False,
                                password_set_via="unknown",
                            )
                            session.add(row)
                            session.flush()
                            identity = UserIdentity(
                                user_id=row.id,
                                issuer=claims["iss"],
                                subject=claims["sub"],
                                email_at_link=links.jit_email(claims),
                            )
                            session.add(identity)
                            session.flush()
                        break
                    except IntegrityError:
                        identity = session.scalar(
                            select(UserIdentity).where(
                                UserIdentity.issuer == claims["iss"], UserIdentity.subject == claims["sub"]
                            )
                        )
                        if identity:
                            row = session.get(User, identity.user_id)
                            creating = False
                            break
                else:
                    raise AuthenticationError("username_conflict", "SSO username unavailable")
            if row.auth_source != "oidc" or row.is_disabled:
                return None, "disabled" if row.is_disabled else "no_access", result
            if creating or settings.mode == "sync":
                row.roles.clear()
                session.flush()
                row.roles.extend(UserRole(role_name=name) for name in result.roles)
                row.is_admin = result.admin
                row.default_role = users._reconcile_default_role(row.default_role, list(result.roles))
            row.mapping_mode_applied = settings.mode
            row.sso_authz_valid_until = now + timedelta(days=7) if settings.mode == "sync" else None
            identity.last_login_at = now
            session.flush()
            if consumed:
                users.materialize_generation(session, row)
            token = issue_session(
                Principal(users._user_to_dict(row)), method="oidc", lifetime_minutes=settings.lifetime_minutes
            )
    return token, refusal, result


def find_identity(issuer: str, subject: str):
    with session_scope() as session:
        row = session.scalar(select(UserIdentity).where(UserIdentity.issuer == issuer, UserIdentity.subject == subject))
        if row is None:
            return None
        return {
            name: getattr(row, name)
            for name in ("id", "user_id", "issuer", "subject", "email_at_link", "created_at", "last_login_at")
        }


def insert_identity(session, *, user_id, issuer, subject, email_at_link=None):
    """Participate in the caller's transaction so future JIT is atomic."""
    row = UserIdentity(user_id=user_id, issuer=issuer, subject=subject, email_at_link=email_at_link)
    session.add(row)
    session.flush()
    return row.id
