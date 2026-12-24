"""Application API for access policies, independent of transports."""

import asyncio
import hashlib
import logging
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Dict
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError

from another_s3_manager.access import passwords, policies, sessions, tokens, users
from another_s3_manager.access.errors import AccessDenied, AuthenticationError, ConfigurationChanged, TokenError
from another_s3_manager.access.principal import BearerAuthentication, Principal, account_identity
from another_s3_manager.constants import BAN_DURATION_MINUTES, MAX_LOGIN_ATTEMPTS, PASSWORD_SET_VIA_UI
from another_s3_manager.models import ApiToken

logger = logging.getLogger("another_s3_manager.auth")
# Failed-attempt windows per username, least recently touched first. Bounded: an
# anonymous client trying distinct usernames must not grow it without limit. Evicting
# the oldest window only forgets a counter that is at most an hour old.
MAX_TRACKED_LOGIN_USERNAMES = 10_000
_login_attempts: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_login_attempts_lock = threading.Lock()

INCORRECT_CREDENTIALS = "Incorrect username or password"
PASSWORD_CHANGE_REQUIRED = "PASSWORD_CHANGE_REQUIRED"

_WRITE_MESSAGES = {
    "writes_disabled": "Server config disables MCP writes",
    "read_only_token": "This token is read-only",
    "deletion_disabled": "Deletion is disabled in server config",
}


def allowed_roles(user: dict, config: dict) -> list[str]:
    return policies.granted_roles(user, config)


def validate_role_grants(roles: list[str], config: dict) -> None:
    """Validate against the snapshot loaded under the caller's role_grants_lock."""
    names = {role["name"] for role in config.get("roles", []) if role.get("name")}
    unknown = list(dict.fromkeys(name for name in roles if name not in names))
    if unknown:
        raise AccessDenied(
            "unknown_role_grants",
            f"Unknown role(s): {', '.join(unknown)}. Create the role first or remove it from the list.",
        )


def require_role_name(role: str | None) -> str:
    if role is None or not role.strip():
        raise AccessDenied("role_required", "A role is required for this request.")
    return role


def require_role(role: str | None, user: dict, config: dict) -> str:
    role = require_role_name(role)
    if not policies.role_is_granted(role, user, config):
        raise AccessDenied("role_not_allowed", f"Access denied: You don't have permission to use role '{role}'")
    return role


def require_bucket(role: str, bucket: str, user: dict, config: dict) -> None:
    """Check the bucket after the caller's role and role-existence checks.

    Keep these checks separate: legacy adapters load configuration between
    them, and role existence has adapter-specific error handling.
    """
    role_config = next((r for r in config.get("roles", []) if r.get("name") == role), None)
    if role_config is None:
        # Callers check existence first; fail closed if one ever does not.
        raise AccessDenied("role_not_found", f"Role '{role}' not found in configuration")
    if not policies.bucket_is_allowed(role_config, bucket):
        raise AccessDenied("bucket_not_allowed", f"bucket '{bucket}' not in allowed_buckets for role '{role}'")


def require_transfer(user: dict, role: str, source_bucket: str, dest_bucket: str, config: dict) -> None:
    """Authorize both ends of a transfer without requiring deletion permission."""
    role = require_role(role, user, config)
    require_bucket(role, source_bucket, user, config)
    require_bucket(role, dest_bucket, user, config)


def require_delete(role_name: str | None, config: dict) -> None:
    if not policies.deletion_allowed(config, None):
        raise AccessDenied("DELETION_DISABLED", _WRITE_MESSAGES["deletion_disabled"])
    if not policies.deletion_allowed(config, role_name):
        raise AccessDenied("DELETION_DISABLED_FOR_ROLE", f"Deleting is turned off for role '{role_name}'")


def require_destructive(user: dict, role: str, bucket: str, config: dict) -> None:
    """Authorize a destructive operation using one supplied state snapshot."""
    role = require_role(role, user, config)
    require_bucket(role, bucket, user, config)
    require_delete(role, config)


def require_not_deletion_disabled(config: dict) -> None:
    """Compatibility API for callers that only know the instance-wide gate."""
    try:
        require_delete(None, config)
    except AccessDenied as error:
        raise AccessDenied("deletion_disabled", error.message) from None


def require_write(token_is_read_only: bool, tool_name: str, config: dict) -> None:
    reason = policies.write_denial(token_is_read_only, tool_name, config)
    if reason is not None:
        raise AccessDenied(reason, _WRITE_MESSAGES[reason], {"tool": tool_name})


def check_ban(username: str) -> bool:
    """Use the expiry decision made by the snapshot reader."""
    return username in users.load_bans()


def _record_login_window(username: str, success: bool) -> tuple[float, int]:
    """Update the bounded LRU and return a snapshot for the caller's database work."""
    with _login_attempts_lock:
        now = time.time()
        window = _login_attempts.pop(username, None)
        attempts = [] if success or window is None else [t for t in window["attempts"] if now - t < 3600]
        if not success:
            attempts.append(now)
        _login_attempts[username] = {"attempts": attempts, "failed_count": len(attempts)}
        while len(_login_attempts) > MAX_TRACKED_LOGIN_USERNAMES:
            _login_attempts.popitem(last=False)
        return now, len(attempts)


def record_login_attempt(username: str, success: bool) -> None:
    """Record a login attempt and ban user if too many failures.

    Admins are exempt from auto-ban: the `admin` username is predictable, and a
    drive-by attacker could lock the only admin out of the system with three
    wrong-password requests. Brute-force defense for admin accounts must come
    from the deployment layer (Cloudflare Access / WAF / strong password / 2FA),
    not from auto-ban.
    """
    current_time, failed_count = _record_login_window(username, success)
    if failed_count < MAX_LOGIN_ATTEMPTS:
        return

    # Only the empty-install fallback needs a preliminary lookup. The writer
    # decides whether the current account is exempt inside its transaction.
    if users.get_user_by_username(username) is None and users.count_users() == 0:
        users.load_users()
    banned_until = current_time + BAN_DURATION_MINUTES * 60
    result = users.ban_user(username, banned_until, current_time, "Too many failed login attempts")
    if result == "admin":
        logger.warning("%d failed login attempts for admin '%s' (not banning)", failed_count, username)
    elif result == "banned":
        from another_s3_manager.metrics import auth_bans_total

        auth_bans_total.inc()
        logger.warning("User %s banned until %s", username, datetime.fromtimestamp(banned_until))


def authenticate_session(token: str, *, require_subject: bool = False) -> Principal:
    payload = sessions.required_session_payload(token)
    if payload is None:
        raise AuthenticationError("invalid_session", "Invalid authentication credentials")
    principal = principal_for(payload["uid"], expected_identity=(payload["uid"], payload["ugen"]))
    if principal.username != payload["sub"]:
        raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
    if principal.user["session_epoch"] != payload["sv"]:
        raise AuthenticationError("SESSION_EPOCH_MISMATCH", "Invalid authentication credentials")
    authenticated = {
        **principal.user,
        "csrf_token": payload["csrf_token"],
        "amr": payload["amr"],
        "sid": payload["sid"],
        # When the session was signed in; MCP OAuth consent requires a recent sign-in (spec 3.4).
        "session_iat": payload["iat"],
    }
    authenticated["session_identity"] = session_identity(authenticated)
    return Principal(authenticated)


def session_token_is_wellformed(token: str) -> bool:
    """DB-free, nonauthoritative upload prefilter."""
    return sessions.required_session_payload(token) is not None


_NO_SNAPSHOT = object()


def principal_for(user_id: int, *, expected_identity=None, _snapshot=_NO_SNAPSHOT) -> Principal:
    """Resolve status once, optionally within an existing trusted fresh snapshot.

    The private seam is only for serialized Access transactions and Storage's
    freshly loaded per-attempt state. It must never receive request-cached data.
    An explicit missing snapshot stays missing; it cannot adopt a replacement.
    """
    user = users.get_user_by_id(user_id) if _snapshot is _NO_SNAPSHOT else _snapshot
    if user is None:
        raise AuthenticationError("user_not_found", "User not found")
    if expected_identity is not None and account_identity(user) != expected_identity:
        raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
    if user.get("is_disabled"):
        raise AuthenticationError("ACCOUNT_DISABLED", "Invalid authentication credentials")
    if user.get("auth_source") == "oidc" and user.get("mapping_mode_applied") == "sync":
        deadline = user.get("sso_authz_valid_until")
        if isinstance(deadline, datetime) and deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=UTC)
        if deadline is None or datetime.now(UTC) >= deadline:
            raise AuthenticationError("SSO_AUTHZ_EXPIRED", "Invalid authentication credentials")
    return Principal(user)


def require_password_current(user: dict) -> None:
    """Refuse an account whose password an admin set and the owner has not changed yet.

    `must_change_password` means the current password is also known to whoever set
    it (an admin, or anyone who saw the channel it travelled over). Until the owner
    chooses their own, the account may only read its own profile, change the password
    and sign out; the web adapter lists those doors. Every other web request and
    every MCP token of the account is refused, existing tokens included: they work
    again, unrevoked, once the password is changed. SSO accounts have no local
    password to change and are never held (the SPA ignores the flag for them too).
    """
    if user.get("must_change_password") and user.get("auth_source", "local") == "local":
        raise AuthenticationError(PASSWORD_CHANGE_REQUIRED, "Change your password before using this account.")


def authenticate_bearer(authorization: str, config_loader: Callable[[], dict]) -> BearerAuthentication:
    if not authorization.startswith("Bearer "):
        raise AuthenticationError("malformed_bearer", "Missing or malformed Bearer token")
    plaintext = authorization[len("Bearer ") :]
    if not plaintext.startswith("as3m_"):
        raise AuthenticationError("wrong_token_prefix", "Token does not start with as3m_")
    result = tokens.find_active_token_with_owner(hashlib.sha256(plaintext.encode()).hexdigest())
    if result is None:
        raise AuthenticationError("invalid_token", "Invalid or revoked token")
    token, user = result
    if user is None:
        raise AuthenticationError("orphan_token", "Token's user no longer exists")
    principal = principal_for(user["id"], expected_identity=account_identity(user))
    require_password_current(principal.user)
    config = config_loader()
    if not pat_allowed(principal.user, policies.personal_tokens_policy(config)):
        raise AuthenticationError(PAT_NOT_ALLOWED, PAT_NOT_ALLOWED_MESSAGE)
    projected_roles = allowed_roles(principal.to_user_dict(), config)
    tokens.touch_last_used(token.id)
    return BearerAuthentication(token, principal, projected_roles)


def _token_actor_id(actor: dict) -> int:
    user_id = users.id_for_username(actor["username"])
    if user_id is None:
        raise TokenError("user_not_found", "User not found")
    return user_id


def _require_token_admin(actor: dict) -> None:
    if not actor.get("is_admin", False):
        raise TokenError("admin_required", "Admin access required")


def _token_actor_guard(
    actor: dict,
    *,
    admin: bool = False,
    owner_id: int | None = None,
    owner_username=None,
    personal_tokens: str | None = None,
):
    """S1: recheck the actor (and the owner of an admin issuance) inside the PAT writer transaction.

    A request authenticated before an epoch bump (link, unlink, Disable, password change)
    cannot create, update or revoke tokens. For admin issuance the owner must still exist
    under that id and, when the request names it, under that username: a SQLite id reused
    after a merge deleted the source must not hand the token to someone else.
    With `personal_tokens` (issuance only) the token's owner must be allowed personal
    tokens under that policy, checked on the same snapshot.
    Returns the actor id for ownership checks.
    """
    expected_identity = account_identity(actor)
    expected_epoch = actor.get("session_epoch")

    def guard(session):
        from sqlalchemy import select

        from another_s3_manager.models import User

        acting = session.execute(select(User).where(User.id == expected_identity[0])).scalar_one_or_none()
        if acting is None:
            raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
        current = users._user_to_dict(users.materialize_generation(session, acting))
        principal_for(acting.id, expected_identity=expected_identity, _snapshot=current)
        if acting.username != actor["username"]:
            raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
        if current["session_epoch"] != expected_epoch:
            raise AuthenticationError("SESSION_EPOCH_MISMATCH", "Invalid authentication credentials")
        require_password_current(current)
        if admin and not acting.is_admin:
            raise TokenError("admin_required", "Admin access required")
        owner_is_admin = acting.is_admin
        if owner_id is not None:
            owner = session.get(User, owner_id)
            if owner is None or (owner_username is not None and owner.username != owner_username):
                raise TokenError("user_not_found", f"User with id {owner_id} not found")
            owner_is_admin = owner.is_admin
        if personal_tokens is not None and not pat_allowed({"is_admin": owner_is_admin}, personal_tokens):
            raise TokenError(
                "pat_not_allowed", "Personal MCP tokens are turned off for this account in the server settings."
            )
        return acting.id

    return guard


def list_account_tokens(actor: dict) -> tuple[list[ApiToken], int, int]:
    user_id = _token_actor_id(actor)
    rows = tokens.list_tokens_for_user(user_id, include_revoked=False)
    return rows, tokens.count_active_tokens_for_user(user_id), tokens.PER_USER_TOKEN_LIMIT


def list_all_account_tokens(actor: dict) -> list[tuple[ApiToken, str]]:
    _require_token_admin(actor)
    return [(token, owner.username) for token, owner in tokens.list_all_tokens(include_revoked=False)]


def create_account_token(
    actor: dict,
    *,
    name: str,
    is_read_only: bool,
    max_read_bytes: int,
    target_user_id: int | None = None,
    owner_username: str | None = None,
) -> tuple[ApiToken, str]:
    """Issue a PAT; `owner_username` pins admin issuance to the account the admin picked."""
    from another_s3_manager.config import load_config

    owner_id = target_user_id

    def issue():
        # Read before the writer transaction: config lock before database writer lock.
        config = load_config()
        policy = policies.personal_tokens_policy(config)
        if owner_id is None:
            guard = _token_actor_guard(actor, personal_tokens=policy)
        else:
            _require_token_admin(actor)
            # Check before INSERT so a missing owner is distinct from a name conflict.
            if users.username_for_id(owner_id) is None:
                raise TokenError("user_not_found", f"User with id {owner_id} not found")
            guard = _token_actor_guard(
                actor, admin=True, owner_id=owner_id, owner_username=owner_username, personal_tokens=policy
            )
        return tokens.create_token(owner_id, name, is_read_only, max_read_bytes, guard=guard, config=config)

    try:
        return users.retry_on_configuration_change(issue)
    except IntegrityError:
        if owner_id is not None and users.username_for_id(owner_id) is None:
            # The owner vanished: a foreign-key failure, not a duplicate name.
            raise TokenError("user_not_found", f"User with id {owner_id} not found") from None
        raise TokenError("name_conflict", f"Token name '{name}' already exists") from None


def revoke_account_token(actor: dict, token_id: int, *, as_admin: bool = False) -> None:
    if as_admin:
        _require_token_admin(actor)
    guard = _token_actor_guard(actor, admin=as_admin)
    try:
        tokens.revoke_token(token_id, by_user_id=None, by_is_admin=as_admin, guard=guard)
    except AccessDenied:
        # The S1 actor recheck (AuthenticationError is a PermissionError too).
        raise
    except PermissionError:
        raise TokenError("revoke_forbidden", "You can only revoke your own tokens") from None


def update_account_token(
    actor: dict,
    token_id: int,
    *,
    as_admin: bool = False,
    name: str | None = None,
    is_read_only: bool | None = None,
    max_read_bytes: int | None = None,
) -> tuple[ApiToken, str | None]:
    if as_admin:
        _require_token_admin(actor)
    guard = _token_actor_guard(actor, admin=as_admin)
    try:
        updated = tokens.update_token(
            token_id=token_id,
            by_user_id=None,
            by_is_admin=as_admin,
            name=name,
            is_read_only=is_read_only,
            max_read_bytes=max_read_bytes,
            guard=guard,
        )
    except AccessDenied:
        # The S1 actor recheck (AuthenticationError is a PermissionError too).
        raise
    except PermissionError:
        raise TokenError("update_forbidden", "You can only update your own tokens") from None
    except IntegrityError:
        raise TokenError("name_conflict", f"Token name '{name}' already exists") from None
    if not as_admin:
        return updated, None
    # Admin responses require the owner's name, read in a fresh session after commit.
    owner_username = users.username_for_id(updated.user_id)
    if owner_username is None:
        raise TokenError("owner_not_found", f"Owner of token {token_id} no longer exists")
    return updated, owner_username


def authenticate_local(username: str, password: str, config: dict) -> Principal:
    policy = _require_local_login(config)
    if check_ban(username):
        # A ban answers exactly like a wrong password, after the same hashing work: only
        # existing non-admin accounts can be banned, so a distinct answer would tell an
        # anonymous caller which usernames exist. The ban stays visible to admins
        # (Bans page, as3m_auth_bans_active) and in the log.
        passwords.verify_dummy_password(password)
        logger.warning("Refused sign-in for banned account %s", username)
        raise AuthenticationError("banned", INCORRECT_CREDENTIALS)
    user = users.get_user_by_username(username)
    if user is None and users.count_users() == 0:
        users.load_users()
        user = users.get_user_by_username(username)
    password_checked = False
    try:
        if user is None:
            raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS)
        if not local_login_allowed(user, policy):
            raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS)
        principal_for(user["id"], expected_identity=account_identity(user))
        if user["auth_source"] != "local":
            raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS)
        password_checked = True
        if not passwords.verify_password(password, user.get("password_hash", "")):
            raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS)
        principal = _confirm_local_sign_in(user, config)
    except AuthenticationError as error:
        if error.code == "LOCAL_LOGIN_DISABLED":
            # Turned off while the password was checked: today's refusal, not a failed attempt.
            raise
        # The login door must not reveal account status or a concurrent revocation,
        # neither by its answer nor by skipping the password hash.
        if not password_checked:
            passwords.verify_dummy_password(password)
        record_login_attempt(username, False)
        raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS) from None
    record_login_attempt(username, True)
    return principal


def _require_local_login(config):
    from .oidc.settings import oidc_settings

    policy = oidc_settings(config).local_login
    if policy == "off":
        raise AuthenticationError("LOCAL_LOGIN_DISABLED", "Local sign-in is disabled")
    return policy


def _confirm_local_sign_in(user, config):
    """Accept a verified password only under the configuration that still admits the account.

    When it moved, the admission is decided again; the password was already checked.
    """

    def confirm(current):
        return _confirm_password_snapshot(user, config=current, sign_in_policy=_require_local_login(current))

    try:
        return confirm(config)
    except ConfigurationChanged:
        from another_s3_manager.config import load_config

        return users.retry_on_configuration_change(lambda: confirm(load_config()))


def _password_snapshot(user):
    return (*account_identity(user), user["session_epoch"], user["password_hash"])


def _confirm_password_snapshot(snapshot, *, new_hash=None, config=None, sign_in_policy=None):
    """A proof of one hash never acquires a later generation or epoch.

    `config` is the configuration that admitted the sign-in or accepted the new password.
    `sign_in_policy` is its local sign-in policy, applied to the account as it is now: a demotion
    leaves the session epoch alone.
    """
    from sqlalchemy import select

    from another_s3_manager.models import User

    with users.write_scope(config) as session:
        row = session.execute(select(User).where(User.id == snapshot["id"])).scalar_one_or_none()
        if row is None:
            raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
        current = users._user_to_dict(users.materialize_generation(session, row))
        principal = principal_for(row.id, expected_identity=account_identity(snapshot), _snapshot=current)
        if current["auth_source"] != "local" or _password_snapshot(current) != _password_snapshot(snapshot):
            raise AuthenticationError("SESSION_EPOCH_MISMATCH", "Invalid authentication credentials")
        if sign_in_policy is not None and not local_login_allowed(current, sign_in_policy):
            raise AuthenticationError("invalid_password", INCORRECT_CREDENTIALS)
        if new_hash is not None:
            users.write_password(row, new_hash, "ui")
            row.must_change_password = False
        return principal


def change_own_password(actor, current_password, new_password, *, policy=None):
    """Replace the actor's own password under `policy`, a loaded configuration (None: no requirements)."""
    principal = principal_for(actor["id"], expected_identity=account_identity(actor))
    snapshot = principal.user
    if snapshot["auth_source"] != "local":
        raise AccessDenied("NO_LOCAL_PASSWORD", "This account has no local password")
    if not passwords.verify_password(current_password, snapshot["password_hash"]):
        raise AuthenticationError("incorrect_current_password", "Current password is incorrect")
    if current_password == new_password:
        raise AccessDenied("same_password", "New password must differ from the current one")
    passwords.require_password_policy(new_password, policy or {})
    new_hash = passwords.hash_password(new_password)
    try:
        _confirm_password_snapshot(snapshot, new_hash=new_hash, config=policy)
    except ConfigurationChanged:
        from another_s3_manager.config import load_config

        def attempt():
            current = load_config()
            passwords.require_password_policy(new_password, current)
            _confirm_password_snapshot(snapshot, new_hash=new_hash, config=current)

        users.retry_on_configuration_change(attempt)


def _current_actor(session, actor):
    """Revalidate the acting account inside the caller's writer transaction."""
    from sqlalchemy import select

    from another_s3_manager.models import User

    acting = session.execute(select(User).where(User.id == actor["id"])).scalar_one_or_none()
    if acting is None:
        raise AuthenticationError("ACCOUNT_REPLACED", "Invalid authentication credentials")
    current_actor = users._user_to_dict(users.materialize_generation(session, acting))
    principal_for(acting.id, expected_identity=account_identity(actor), _snapshot=current_actor)
    if current_actor["session_epoch"] != actor["session_epoch"]:
        raise AuthenticationError("SESSION_EPOCH_MISMATCH", "Invalid authentication credentials")
    return acting, current_actor


def _admin_actor(session, actor):
    acting, _ = _current_actor(session, actor)
    if not acting.is_admin:
        raise AccessDenied("admin_required", "Admin privileges required")
    return acting


def require_current_admin(session, actor):
    """The web actor of a write that another context commits, rechecked in its transaction.

    The same rules as every account change: the account still exists unchanged, its session was
    not ended, it is enabled, an administrator, and owes no password change.
    """
    require_password_current(users._user_to_dict(_admin_actor(session, actor)))


def _lifecycle(actor, username, changes, *, deleting=False, config=None):
    from sqlalchemy import select

    from another_s3_manager.models import User

    with users.write_scope(config) as session:
        acting = _admin_actor(session, actor)
        row = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if row is None:
            if deleting:
                return None
            raise AccessDenied("account_not_found", "User not found")
        if not deleting and row.auth_source == "oidc":
            if any(key in changes for key in ("password_hash", "password", "must_change_password")):
                raise AccessDenied("NO_LOCAL_PASSWORD", "This account has no local password")
            if row.mapping_mode_applied == "sync" and any(key in changes for key in ("is_admin", "allowed_roles")):
                raise AccessDenied("MANAGED_BY_SSO", "Access is managed by SSO")
        if row.id == acting.id:
            if deleting:
                raise AccessDenied("self_delete", "Cannot delete yourself")
            if changes.get("is_admin") is False:
                raise AccessDenied("self_demote", "You can't remove your own admin rights.")
            if changes.get("is_disabled") is True:
                raise AccessDenied("self_disable", "Cannot disable yourself")
        removes_admin = deleting or changes.get("is_admin") is False or changes.get("is_disabled") is True
        if removes_admin and row.is_admin and not row.is_disabled and row.auth_source == "local":
            if users.count_enabled_local_admins(session) <= 1:
                raise AccessDenied("LAST_LOCAL_ADMIN", "Cannot remove the last enabled local administrator")
        if deleting:
            session.delete(row)
            return None
        changes = dict(changes)
        if "password_hash" in changes:
            # A reset, also of the actor's own password: only change_own_password keeps the tokens.
            provenance = changes.pop("password_set_via", PASSWORD_SET_VIA_UI)
            users.reset_password(session, row, changes.pop("password_hash"), provenance)
        return users.update_user(username, _session=session, **changes)


def update_account(actor, username, changes, *, config=None):
    """Change an account. `config` is the configuration the grants or the password were checked
    against; ConfigurationChanged means it has to be checked again."""
    return _lifecycle(actor, username, changes, config=config)


def delete_account(actor, username):
    return _lifecycle(actor, username, {}, deleting=True)


def local_login_allowed(user, policy):
    return (
        policy != "off"
        and user.get("auth_source", "local") == "local"
        and not user.get("is_disabled")
        and (policy == "all" or user.get("is_admin") is True)
    )


PAT_NOT_ALLOWED = "PAT_NOT_ALLOWED"
PAT_NOT_ALLOWED_MESSAGE = (
    "Personal tokens are turned off for this account. Remove the Authorization header and connect with SSO."
)


def pat_allowed(user, policy):
    """The one personal-token rule (`mcp_oauth.personal_tokens`), checked on use and on create.

    The policy never revokes a token: switching it back makes existing tokens work again.
    """
    return policy == "all" or (policy == "admins" and user.get("is_admin") is True)


def managed_by_sso(user):
    return user.get("auth_source") == "oidc" and user.get("mapping_mode_applied") == "sync"


def session_identity(user):
    import hmac

    return hmac.new(
        sessions.get_jwt_secret_key().encode(),
        ("asm-session-identity\0" + str(user["id"]) + "\0" + user["auth_generation"] + "\0" + user["sid"]).encode(),
        hashlib.sha256,
    ).hexdigest()


def oidc_runtime(config, *, public=False):
    from .oidc.discovery import discovery_for
    from .oidc.settings import oidc_settings

    settings = oidc_settings(config)
    available = False
    if settings.enabled:
        discovery = discovery_for(settings)
        with discovery.lock:
            available = discovery.evaluate_snapshot(discovery.snapshot) == "available"
    if public:
        return {
            "oidc_enabled": settings.enabled,
            "oidc_available": available,
            "oidc_display_name": settings.display_name,
            "local_login": settings.local_login,
        }
    return {
        "issuer": settings.issuer,
        "client_id": settings.client_id,
        "oidc_enabled": settings.enabled,
        "oidc_available": available,
        "effective_local_login": settings.local_login,
        "mapping_mode": settings.mode,
    }


def oidc_startup(config):
    """Validate OIDC once at startup: settings, a readable secret source, loud dev flags."""
    from .oidc.settings import client_secret, oidc_settings

    settings = oidc_settings(config)
    if settings.enabled:
        # Fails startup on an unreadable or empty secret file; later reads happen only
        # at token exchange, so rotation needs no restart and nothing else depends on it.
        client_secret()
    if settings.allow_http:
        logger.warning(
            "OIDC_ALLOW_INSECURE_HTTP is enabled: plain HTTP is accepted for IdP origins listed in "
            "OIDC_ALLOWED_PRIVATE_ORIGINS. Development and trusted networks only."
        )
    return settings


def _oidc_client_secret():
    """The current secret, or None (logged as a category) when its source is unusable."""
    from .oidc.settings import client_secret

    try:
        return client_secret()
    except ValueError:
        logger.warning("OIDC client secret unavailable category=client_secret_unavailable")
        return None


def start_oidc_login(return_to: str, transaction_cookies):
    from another_s3_manager.config import load_config

    from .oidc.discovery import OidcUnavailable, discovery_for
    from .oidc.settings import oidc_settings
    from .oidc.transactions import OidcStart, new_transaction

    settings = oidc_settings(load_config())
    if not settings.enabled:
        return OidcStart("/login", code="OIDC_DISABLED")
    if _oidc_client_secret() is None:
        # Do not send the browser to the IdP when the code could never be exchanged.
        return OidcStart("/login", code="OIDC_UNAVAILABLE")
    try:
        snapshot = discovery_for(settings).current()
        return new_transaction(return_to, transaction_cookies, settings, snapshot.metadata)
    except OidcUnavailable:
        return OidcStart("/login", code="OIDC_UNAVAILABLE")


async def complete_oidc_login(query, transaction_cookies):
    # All blocking networking/SQLite is confined to a worker, outside the event loop.
    from another_s3_manager.config import ConfigInvalid

    from .oidc.transactions import CookieOperation, OidcCompletion, transaction_cookie_name

    try:
        return await asyncio.to_thread(_complete_oidc_login, dict(query), dict(transaction_cookies))
    except (ConfigInvalid, ConfigurationChanged):
        # Reaches the web handler, which answers 503 with the reason.
        raise
    except Exception:
        name = transaction_cookie_name(query.get("state", ""), max_length=None)
        operations = (CookieOperation(name),) if name else ()
        logger.warning("OIDC outcome=refused category=internal_failure")
        return OidcCompletion("/login?sso_error=other", operations, code="other")


def _complete_oidc_login(query, cookies):
    from another_s3_manager.config import load_config, security_snapshot
    from another_s3_manager.metrics import auth_logins_total

    from .oidc.client import InvalidIdToken, OidcClientRejected, exchange_code
    from .oidc.discovery import OidcUnavailable, discovery_for
    from .oidc.identities import commit_login, login_snapshot
    from .oidc.settings import oidc_settings
    from .oidc.transactions import OidcCompletion, consume_transaction, safe_return_to

    tx, operations = consume_transaction(query, cookies)
    sub_hash, matched_rules = "unknown", 0

    def refusal(code, category, hint=None):
        auth_logins_total.labels(method="oidc", result=category).inc()
        if hint:
            # An operator problem, not a user one: one warning naming what to check.
            logger.warning("OIDC outcome=refused category=%s hint=%s", category, hint)
        else:
            logger.info(
                "OIDC outcome=refused category=%s sub_hash=%s issuer_host=%s matched_rules=%s",
                category,
                sub_hash,
                urlsplit(settings.issuer).hostname,
                matched_rules,
            )
        return OidcCompletion("/login?sso_error=" + code, operations, code=code)

    settings = oidc_settings(load_config())
    if not settings.enabled:
        return refusal("OIDC_DISABLED", "oidc_state")
    if tx is None:
        return refusal("expired", "oidc_state")
    if "error" in query:
        return refusal(
            query["error"] if query["error"] in {"access_denied", "login_required"} else "other", "oidc_state"
        )
    code = query.get("code")
    if not isinstance(code, str) or not code or len(code) > 8192:
        return refusal("expired", "oidc_state")
    secret = _oidc_client_secret()
    if secret is None:
        return refusal("idp_unavailable", "client_secret_unavailable")
    try:
        discovery = discovery_for(settings)
        claims = exchange_code(discovery, discovery.current(), settings, code, tx, secret)
    except OidcClientRejected:
        return refusal(
            "OIDC_CLIENT_REJECTED", "client_rejected", hint="check OIDC_CLIENT_SECRET or OIDC_CLIENT_SECRET_FILE"
        )
    except OidcUnavailable:
        return refusal("idp_unavailable", "idp_unavailable")
    except InvalidIdToken:
        return refusal("invalid_token", "oidc_token")
    sub_hash = hashlib.sha256(claims["sub"].encode()).hexdigest()
    expected = login_snapshot(claims["iss"], claims["sub"])
    seed_hash = passwords.hash_password(os.environ.get("ADMIN_PASSWORD", "change_me_pls")) if expected is None else None

    def commit():
        # Only this part repeats when the configuration moves: the code is already exchanged.
        with security_snapshot() as config:
            current = oidc_settings(config)
            if current.issuer != settings.issuer or current.client_id != settings.client_id:
                return None
            return current, commit_login(claims, config, current, expected, seed_hash)

    try:
        committed = users.retry_on_configuration_change(commit)
    except AuthenticationError:
        return refusal("username_conflict", "oidc_conflict")
    if committed is None:
        return refusal("expired", "oidc_state")
    current, (token, error, mapped) = committed
    matched_rules = mapped.matched_rules
    if error:
        return refusal(error, "disabled" if error == "disabled" else "oidc_no_access")
    logger.info(
        "OIDC outcome=success sub_hash=%s issuer_host=%s matched_rules=%s",
        hashlib.sha256(claims["sub"].encode()).hexdigest(),
        urlsplit(settings.issuer).hostname,
        mapped.matched_rules,
    )
    auth_logins_total.labels(method="oidc", result="success").inc()
    return OidcCompletion(
        safe_return_to(tx["rt"]), operations, session=token, lifetime_minutes=current.lifetime_minutes
    )


def recovery_target_identity(username):
    """Resolve the console recovery target without exposing account credentials."""
    snapshot = users.get_user_by_username(username)
    return account_identity(snapshot) if snapshot is not None else None


def recovery_password_policy() -> tuple[dict, bool]:
    """Return only the console password requirements and whether recovery used the fallback."""
    policy, config = _recovery_policy()
    return policy, config is None


def _recovery_policy() -> tuple[dict, dict | None]:
    """The password requirements and the configuration they are from, None for the fallback."""
    from another_s3_manager.config import ConfigInvalid, load_config

    fallback = {
        "password_min_length": 8,
        "password_min_uppercase": 1,
        "password_min_lowercase": 1,
        "password_min_digits": 1,
        "password_min_special": 0,
    }
    try:
        config = load_config(force_reload=True)
    except (ConfigInvalid, ValueError, OSError):
        return fallback, None
    return {key: config[key] for key in fallback if key in config}, config


def require_recovery_password(password: str) -> bool:
    """Raise on refusal, otherwise return whether the fallback policy was used."""
    return _require_recovery_password(password) is None


def _require_recovery_password(password: str) -> dict | None:
    policy, config = _recovery_policy()
    passwords.require_password_policy(password, policy, report_failures=config is not None)
    return config


def write_recovery_password(password: str, write: Callable[[dict | None], Any]) -> Any:
    """Check the console policy, then call `write(config)`; both again if the configuration moved.

    `write` hands `config` to the repository that commits. It is None under the fallback policy:
    an unreadable configuration never blocks a recovery, so there is nothing to confirm.
    """
    from another_s3_manager.config import operation

    with operation():
        return users.retry_on_configuration_change(lambda: write(_require_recovery_password(password)))


def recover_local_account(username, *, password=None, enable=False, expected_identity=None):
    from sqlalchemy import select

    from another_s3_manager.models import User

    snapshot = users.get_user_by_username(username)
    if snapshot is None:
        raise AccessDenied("account_not_found", "User not found")
    expected_identity = expected_identity or account_identity(snapshot)

    def write(config, new_hash=None):
        with users.write_scope(config) as session:
            row = session.scalar(select(User).where(User.username == username))
            if row is None or account_identity(users._user_to_dict(row)) != expected_identity:
                raise AuthenticationError("ACCOUNT_REPLACED", "Account changed")
            if enable:
                row.is_disabled = False
            else:
                users.become_local(session, row, new_hash, "cli", must_change_password=False)

    if enable:
        write(None)
    else:
        if not isinstance(password, str) or not password.strip() or password == "!":
            raise AccessDenied("password_policy", "Password does not meet policy")
        require_recovery_password(password)
        new_hash = passwords.hash_password(password)
        write_recovery_password(password, lambda config: write(config, new_hash))
    logger.warning("Console recovery action=%s target=%s outcome=success", "enable" if enable else "local", username)


# ---------------------------------------------------------------------------
# SSO account linking (ASM-91): actor-checked entry points over oidc/links.py
# ---------------------------------------------------------------------------

_MAX_LINK_CANDIDATES = 500


def _link_denied(code, message):
    return AccessDenied(code, message)


def _link_context():
    """Lock order role_grants_lock -> config lock -> database writer lock; `now` after the lock.

    Enters again while the configuration moves; the body then runs once, on a confirmed one.
    """
    from contextlib import ExitStack, contextmanager

    from another_s3_manager.config import security_snapshot

    from .oidc.settings import oidc_settings

    def enter():
        with ExitStack() as stack:
            config = stack.enter_context(security_snapshot())
            session = stack.enter_context(users.write_scope(config))
            return config, session, stack.pop_all()

    @contextmanager
    def scope():
        config, session, stack = users.retry_on_configuration_change(enter)
        with stack:
            yield config, oidc_settings(config), session, datetime.now(UTC)

    return scope()


def _link_target(session, user_id):
    from another_s3_manager.models import User

    row = session.get(User, user_id) if type(user_id) is int else None
    if row is None:
        raise AccessDenied("account_not_found", "User not found")
    return row


def _account_projection(session, row, issuer, now):
    from .oidc import links

    return {
        "id": row.id,
        "username": row.username,
        "is_admin": row.is_admin,
        "auth_source": row.auth_source,
        "is_disabled": row.is_disabled,
        "managed_by_sso": managed_by_sso(
            {"auth_source": row.auth_source, "mapping_mode_applied": row.mapping_mode_applied}
        ),
        "created_at": links.iso(row.created_at),
        "allowed_roles": users._grant_names(row),
        "sso_link": links.projection(row, links.identity_of(session, row.id), issuer, now),
        "sso_waiting_first_login": links.sso_waiting_first_login(row, now),
    }


def _pending_unavailable(settings, row):
    if not settings.email_linking:
        return "EMAIL_LINKING_OFF"
    if not settings.enabled:
        return "SSO_NOT_CONFIGURED"
    if row.is_admin:
        return "ADMIN_NEEDS_MERGE"
    return None


def _unlink_unavailable(settings, row):
    future = {"auth_source": "local", "is_admin": row.is_admin, "is_disabled": False}
    return None if local_login_allowed(future, settings.local_login) else "LOCAL_LOGIN_UNAVAILABLE"


def sso_links_for_admin(config) -> dict:
    """user_id -> {"sso_link", "sso_waiting_first_login"} for the admin users list."""
    from sqlalchemy import select

    from another_s3_manager.database import session_scope
    from another_s3_manager.models import User

    from .oidc import links
    from .oidc.settings import oidc_settings

    issuer = oidc_settings(config).issuer
    now = datetime.now(UTC)
    with session_scope() as session:
        states = links.projections_for_admin(session, issuer, now)
        return {
            row.id: {"sso_link": states[row.id], "sso_waiting_first_login": links.sso_waiting_first_login(row, now)}
            for row in session.scalars(select(User))
        }


def sso_link_preview(actor, user_id) -> dict:
    """The single preview for every state: consequences, allowed actions and their confirm tokens."""
    from .oidc import links

    with _link_context() as (config, settings, session, now):
        _admin_actor(session, actor)
        row = _link_target(session, user_id)
        identity = links.identity_of(session, row.id)
        state = links.link_state(row, identity, settings.issuer, now)
        actions = []
        # Only a local account can be a link target (L1/L2); an SSO account without an
        # identity row is offered nothing here.
        if row.auth_source == "local" and state in {"none"} | links.DEAD_PENDING_STATES:
            actions.append("merge")
            if _pending_unavailable(settings, row) is None:
                actions.append("pending")
        if state in links.PENDING_STATES:
            actions.insert(0, "cancel")
        if state in links.LINKED_STATES:
            actions.append("unlink")
        if state == "retained":
            actions.append("remove")
        confirm = {
            action: links.confirm_token(
                session, action, mode=settings.mode, issuer=settings.issuer, target=row, identity=identity
            )
            for action in actions
            if action != "merge"
        }
        return {
            "user_id": row.id,
            "username": row.username,
            "is_admin": row.is_admin,
            "is_disabled": row.is_disabled,
            "must_change_password": row.must_change_password,
            "sso_link": links.projection(row, identity, settings.issuer, now),
            "mode": settings.mode,
            "sso_configured": settings.enabled,
            "email_linking": settings.email_linking,
            "local_login": settings.local_login,
            "active_pats": len(tokens.active_token_ids(session, row.id)),
            "actions": actions,
            "confirm": confirm,
            "pending_unavailable_reason": _pending_unavailable(settings, row),
            "unlink_unavailable_reason": _unlink_unavailable(settings, row) if state in links.LINKED_STATES else None,
        }


def _require_linkable_target(session, row, settings, now):
    """L1/L2 target rules: local, enabled, no live identity. Returns a dead pending row or None."""
    from .oidc import links

    if row.auth_source != "local":
        raise _link_denied("NOT_LOCAL", "Only a local account can be linked.")
    identity = links.identity_of(session, row.id)
    state = links.link_state(row, identity, settings.issuer, now)
    if state not in {"none"} | links.DEAD_PENDING_STATES:
        raise _link_denied("ALREADY_LINKED", "This account already has an SSO link.")
    if row.is_disabled:
        raise _link_denied("LINK_TARGET_DISABLED", "Enable this account before linking it.")
    return identity


def _require_not_last_local_admin(session, row):
    if row.is_admin and not row.is_disabled and row.auth_source == "local":
        if users.count_enabled_local_admins(session) <= 1:
            raise _link_denied("LAST_LOCAL_ADMIN", "Cannot link the last enabled local administrator")


def _merge_source(session, actor_row, target, source_id, issuer):
    from another_s3_manager.models import User

    from .oidc import links

    if source_id == target.id:
        raise _link_denied("LINK_SAME_ACCOUNT", "An account cannot be merged into itself.")
    source = session.get(User, source_id) if type(source_id) is int else None
    if source is None:
        raise _link_denied(
            "LINK_STATE_CHANGED", "The account changed since this page was loaded. Reload and try again."
        )
    if source.id == actor_row.id:
        raise _link_denied("SOURCE_IS_SELF", "You cannot merge away the account you are signed in with.")
    source_identity = links.identity_of(session, source.id)
    if source.auth_source != "oidc" or not links.real_identity(source_identity, issuer):
        raise _link_denied(
            "SOURCE_NOT_SSO", "The chosen account is not an SSO account of the current identity provider."
        )
    if source.is_disabled:
        raise _link_denied("SOURCE_DISABLED", "Enable the SSO account before merging it.")
    return source, source_identity


def sso_link_candidates(actor, user_id) -> dict:
    """L1 picker: SSO accounts of the current issuer, newest SSO login first, capped at 500."""
    from .oidc import links

    with _link_context() as (config, settings, session, now):
        acting = _admin_actor(session, actor)
        row = _link_target(session, user_id)
        target_identity = _require_linkable_target(session, row, settings, now)
        if not settings.enabled:
            return {"mode": settings.mode, "truncated": False, "candidates": []}
        found = links.real_identities(session, settings.issuer, {acting.id, row.id}, _MAX_LINK_CANDIDATES + 1)
        candidates = []
        for source, identity in found[:_MAX_LINK_CANDIDATES]:
            candidates.append(
                {
                    "id": source.id,
                    "username": source.username,
                    "created_at": links.iso(source.created_at),
                    **links.identity_summary(identity),
                    "is_disabled": source.is_disabled,
                    "active_pats": len(tokens.active_token_ids(session, source.id)),
                    "roles": users._grant_names(source),
                    "is_admin": source.is_admin,
                    "confirm": links.confirm_token(
                        session,
                        "merge",
                        mode=settings.mode,
                        issuer=settings.issuer,
                        target=row,
                        identity=target_identity,
                        source=source,
                        source_identity=identity,
                    ),
                }
            )
        return {"mode": settings.mode, "truncated": len(found) > _MAX_LINK_CANDIDATES, "candidates": candidates}


def link_sso_merge(actor, user_id, *, source_id, confirm, confirm_username=None) -> dict:
    """L1: move an SSO account's identity onto a local account and delete the duplicate."""
    from .oidc import links

    with _link_context() as (config, settings, session, now):
        acting = _admin_actor(session, actor)
        row = _link_target(session, user_id)
        if not settings.enabled:
            raise _link_denied("SSO_NOT_CONFIGURED", "SSO is not configured.")
        dead = _require_linkable_target(session, row, settings, now)
        source, source_identity = _merge_source(session, acting, row, source_id, settings.issuer)
        _require_not_last_local_admin(session, row)
        links.require_confirm(
            links.confirm_token(
                session,
                "merge",
                mode=settings.mode,
                issuer=settings.issuer,
                target=row,
                identity=dead,
                source=source,
                source_identity=source_identity,
            ),
            confirm,
        )
        if row.is_admin and confirm_username != source.username:
            raise _link_denied("CONFIRM_USERNAME_MISMATCH", "The typed username does not match the SSO account.")
        if dead is not None:
            links.delete_identity(session, dead)
        removed_tokens = len(tokens.active_token_ids(session, source.id))
        removed_username, removed_id = source.username, source.id
        # Move the identity first, flush, then delete the source: no cascade can reach the row.
        links.move_identity(session, source_identity, row)
        session.delete(source)
        session.flush()
        revoked, _ = links.become_sso(session, row, settings.mode, now)
        session.flush()
        logger.info("OIDC link action=merge user=%s removed=%s", row.id, removed_id)
        return {
            "user": _account_projection(session, row, settings.issuer, now),
            "removed": removed_username,
            "revoked_tokens": removed_tokens + revoked,
        }


def link_sso_pending(actor, user_id, *, email, days, confirm=None) -> dict:
    """L2: a pending link on a non-admin local account, consumed by the first verified SSO login."""
    from .oidc import links

    with _link_context() as (config, settings, session, now):
        # A stale actor is refused (401) before any input validation (422).
        _admin_actor(session, actor)
        days = links.validate_days(days)
        address = links.validate_admin_email(email)
        row = _link_target(session, user_id)
        reason = _pending_unavailable(settings, row)
        if reason == "EMAIL_LINKING_OFF":
            raise _link_denied(reason, "The operator has to turn on auth.oidc.email_linking first.")
        if reason == "SSO_NOT_CONFIGURED":
            raise _link_denied(reason, "SSO is not configured.")
        dead = _require_linkable_target(session, row, settings, now)
        if reason == "ADMIN_NEEDS_MERGE":
            raise _link_denied(reason, "Administrators can only be linked by merging.")
        _require_not_last_local_admin(session, row)
        links.require_confirm(
            links.confirm_token(
                session, "pending", mode=settings.mode, issuer=settings.issuer, target=row, identity=dead
            ),
            confirm,
        )
        if dead is not None:
            links.delete_identity(session, dead)
        if links.drop_dead_pending_for_email(session, settings.issuer, address, now) is not None:
            raise _link_denied("LINK_EMAIL_PENDING", "Another account already waits for this email.")
        if links.email_in_use(session, settings.issuer, address):
            raise _link_denied("LINK_EMAIL_IN_USE", "An SSO account already uses this email.")
        links.write_pending(session, row, settings.issuer, address, days, now)
        logger.info("OIDC link action=pending user=%s days=%s", row.id, days)
        return {"user": _account_projection(session, row, settings.issuer, now), "removed": None, "revoked_tokens": 0}


def unlink_sso(actor, user_id, *, confirm, password_hash=None, password=None) -> dict:
    """L3: cancel a pending link, remove a retained one, or unlink an SSO account back to local.

    `password` is the plaintext of `password_hash`: hashing stays outside the locks, the policy
    is checked against the configuration this unlink commits under.
    """
    from .oidc import links

    with _link_context() as (config, settings, session, now):
        _admin_actor(session, actor)
        row = _link_target(session, user_id)
        identity = links.identity_of(session, row.id)
        state = links.link_state(row, identity, settings.issuer, now)
        if state == "none":
            raise _link_denied("NOT_LINKED", "This account has no SSO link.")
        action = "cancel" if state in links.PENDING_STATES else "remove" if state == "retained" else "unlink"
        if action == "unlink" and _unlink_unavailable(settings, row):
            raise _link_denied(
                "LOCAL_LOGIN_UNAVAILABLE",
                f"Local sign-in is off for this account (LOCAL_LOGIN={settings.local_login}); "
                "change it first or use console recovery",
            )
        links.require_confirm(
            links.confirm_token(
                session, action, mode=settings.mode, issuer=settings.issuer, target=row, identity=identity
            ),
            confirm,
        )
        revoked = 0
        if action == "unlink" and not password_hash:
            raise _link_denied("PASSWORD_REQUIRED", "A temporary password is required.")
        if action == "unlink" and password is not None:
            passwords.require_password_policy(password, config)
        links.delete_identity(session, identity)
        if action == "unlink":
            revoked = users.become_local(session, row, password_hash, "ui", must_change_password=True)
            session.flush()
        logger.info("OIDC link action=%s user=%s", action, row.id)
        return {
            "action": action,
            "user": _account_projection(session, row, settings.issuer, now),
            "revoked_tokens": revoked,
        }


# ---------------------------------------------------------------------------
# MCP OAuth facade (1.8.0, ASM-18). The rules live in access/oauth/.
# ---------------------------------------------------------------------------


def authenticate_mcp_bearer(authorization: str, config_loader: Callable[[], dict]) -> BearerAuthentication:
    """The one /mcp bearer dispatcher: `as3m_oat_` goes to OAuth, any other token to the PAT path.

    The PAT path adds the personal-token policy (spec 7). Every refusal is an
    AuthenticationError; the MCP adapter answers HTTP 401 for all of them.
    """
    from .oauth import flow
    from .oauth.tokens import ACCESS_PREFIX, ACCESS_TOKEN_LENGTH

    token = authorization[len("Bearer ") :] if authorization.startswith("Bearer ") else ""
    # The length too: a PAT (as3m_ + 43 characters) may begin with as3m_oat_ by chance.
    if token.startswith(ACCESS_PREFIX) and len(token) == ACCESS_TOKEN_LENGTH:
        return flow.authenticate_access_token(token, config_loader)
    return authenticate_bearer(authorization, config_loader)


def mcp_oauth_settings(config: dict):
    """Validate `mcp_oauth` (ValueError makes it the invalid-config path)."""
    from .oauth.settings import mcp_oauth_settings as settings

    return settings(config)


def mcp_oauth_setting_names() -> frozenset[str]:
    """Every key `mcp_oauth` may hold."""
    from .oauth.settings import SETTING_NAMES

    return SETTING_NAMES


def mcp_access_summary(user: dict, config: dict) -> dict:
    """What the web UI tells this account about MCP access (consent and token pages).

    `enabled` is the MCP kill switch, `connect_apps` whether apps can connect through the
    instance's sign-in (OAuth answers at all), `personal_tokens` the personal-token rule
    for this account. A malformed `mcp_oauth` is the invalid-config path before this runs.
    """
    from .oauth.settings import available

    settings = mcp_oauth_settings(config)
    return {
        "enabled": bool(config.get("mcp_enabled", True)),
        "connect_apps": available(settings, config),
        "personal_tokens": pat_allowed(user, policies.personal_tokens_policy(config)),
    }


def mcp_resource_metadata_url(config: dict) -> str | None:
    from .oauth import flow

    return flow.resource_metadata_url(config)


def mcp_oauth_root_paths(config: dict) -> tuple[str, ...]:
    from .oauth import flow

    return flow.root_paths(config)


def oauth_metadata(document: str, suffix: str) -> dict:
    """`protected-resource` (RFC 9728) or `authorization-server` (RFC 8414) for a well-known suffix."""
    from .oauth import flow

    if document == "protected-resource":
        return flow.protected_resource_metadata(suffix)
    return flow.authorization_server_metadata(suffix)


def start_authorization(params, client_ip: str):
    from .oauth import flow

    return flow.start_authorization(params, client_ip)


def read_authorization_request(actor: dict, request_id, binding) -> dict:
    from .oauth import flow

    return flow.read_authorization_request(actor, request_id, binding)


def decide_authorization(actor: dict, request_id, binding, *, approve: bool, allow_write: bool) -> str:
    from .oauth import flow

    return flow.decide_authorization(actor, request_id, binding, approve=approve, allow_write=allow_write)


def exchange_token(form, client_ip: str) -> dict:
    from .oauth import flow

    return flow.exchange_token(form, client_ip)


def revoke_oauth_token(form, client_ip: str) -> None:
    from .oauth import flow

    flow.revoke_token(form, client_ip)


def list_connected_apps(actor: dict) -> list[dict]:
    from .oauth import flow

    return flow.list_connected_apps(actor)


def disconnect_app(actor: dict, grant_id: int) -> None:
    from .oauth import flow

    flow.disconnect_app(actor, grant_id)
