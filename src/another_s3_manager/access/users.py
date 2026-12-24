"""User and ban management — SQLAlchemy-backed.

Public API surface (load_users, save_users, load_bans, save_bans, create_user,
update_user, delete_user, get_user_by_username, get_all_users, get_available_roles)
is preserved unchanged so callers in auth.py and main.py need no edits.
"""

import logging
import os
import threading
import time
from collections.abc import Callable, Collection, Iterable
from contextlib import contextmanager, nullcontext
from typing import Any, Dict, List, Literal, Mapping, Optional, Sequence

from sqlalchemy import Row, bindparam, delete, func, select, update
from sqlalchemy.orm import Session, joinedload, selectinload

from another_s3_manager import database
from another_s3_manager.access.errors import AccessDenied, ConfigurationChanged, InvalidUsername
from another_s3_manager.access.policies import effective_allowed_roles as effective_allowed_roles
from another_s3_manager.constants import (
    DEFAULT_ADMIN_PASSWORD,
    PASSWORD_SET_VIA_CLI,
    PASSWORD_SET_VIA_ENV,
    PASSWORD_SET_VIA_UI,
    PASSWORD_SET_VIA_UNKNOWN,
    get_users_file,
)
from another_s3_manager.database import begin_write, session_scope
from another_s3_manager.models import Ban, User, UserRole, new_auth_generation

logger = logging.getLogger(__name__)

# Serialize config publication and grant writes in the single application process.
role_grants_lock = threading.RLock()


@contextmanager
def write_scope(config: Mapping | None = None):
    """Lock grants before serializing SQLite writers, including other processes.

    `config` is what the write was decided on, as `config.load_config()` returned it. An outdated
    one raises ConfigurationChanged before the block runs, and the one that passed stays the
    current one until the commit. The order is grants lock, configuration lock, database writer:
    a managed file is read again before the transaction, never inside it. None and a plain
    dictionary carry no check: nothing to confirm.
    """
    hold, recheck = getattr(config, "hold", nullcontext), getattr(config, "recheck", None)
    with role_grants_lock, hold(), session_scope() as session:
        begin_write(session)
        if recheck is not None:
            recheck(session)
        yield session


_CONFIGURATION_ATTEMPTS = 3


def retry_on_configuration_change[T](attempt: Callable[[], T]) -> T:
    """Run `attempt` again, from its own `load_config()` on, when the configuration moved under it.

    Keep external calls and password hashing outside `attempt`. The last ConfigurationChanged
    leaves: a configuration that changes three times in a row is not decided on by waiting.
    """
    for remaining in reversed(range(_CONFIGURATION_ATTEMPTS)):
        try:
            return attempt()
        except ConfigurationChanged:
            if not remaining:
                raise
    raise AssertionError("unreachable")


def materialize_generation(session, user):
    """Compare-and-set legacy NULL storage; never rotate a populated value."""
    if user.auth_generation is None:
        session.execute(
            update(User)
            .where(User.id == user.id, User.auth_generation.is_(None))
            .values(auth_generation=new_auth_generation()),
            execution_options={"synchronize_session": False},
        )
        session.refresh(user)
    return user


def write_password(user, new_hash, provenance):
    """Every password writer uses this inside its serialized transaction."""
    if user.password_hash != new_hash:
        user.password_hash = new_hash
        user.session_epoch += 1
        user.password_set_via = provenance


def reset_password(session, user, new_hash, provenance) -> int:
    """A reset: the new password, and no personal tokens.

    Every reset goes through here, an administrator's reset of their own account included; only
    `change_own_password` uses `write_password` and keeps the tokens. In the caller's writer
    transaction; how many tokens it revoked.
    """
    from another_s3_manager.access import tokens  # tokens.py imports this module

    write_password(user, new_hash, provenance)
    return tokens.revoke_active_tokens(session, user.id)


def count_enabled_local_admins(session) -> int:
    """The one count behind every last-enabled-local-admin guard (lifecycle and SSO linking)."""
    return session.scalar(
        select(func.count())
        .select_from(User)
        .where(User.is_admin.is_(True), User.is_disabled.is_(False), User.auth_source == "local")
    )


def become_local(session, user, new_hash, provenance, *, must_change_password) -> int:
    """Turn an account into a local one: console recovery (--local) and SSO Unlink.

    A reset (`reset_password`): how many personal tokens it revoked. The password writer bumps
    the session epoch exactly once; nothing here bumps it again. Grants, admin and disabled stay
    as they are.
    """
    revoked = reset_password(session, user, new_hash, provenance)
    user.auth_source = "local"
    user.must_change_password = must_change_password
    user.mapping_mode_applied = None
    user.sso_authz_valid_until = None
    return revoked


def _grant_names(user: User) -> list[str]:
    """Preserve SQLite BINARY order, including the implicit first grant, on every dialect."""
    return sorted(role.role_name for role in user.roles)


def validate_new_username(username: str) -> None:
    if "\0" in username:
        raise InvalidUsername("Username must not contain a NUL character.")
    if len(username) > 255:
        raise InvalidUsername("Username must be at most 255 characters.")


def stored_name_problem(name: str) -> str | None:
    """Return a diagnostic suffix for an existing role or issuer on a server database."""
    # Never connect from inside a configuration load. Startup rechecks the effective names.
    engine = database._engine
    if engine is None or engine.dialect.name == "sqlite":
        return None
    if "\0" in name:
        return "contains a NUL character, which the database cannot store."
    if len(name) > 255:
        return f"'{name[:40]}…' is {len(name)} characters; on PostgreSQL and MySQL the limit is 255."
    return None


def check_startup_names(role_names: Iterable[str] = ()) -> None:
    """Resolve the dialect outside publication locks, then check the issuer and these role names against it."""
    from another_s3_manager.config import StoredNameInvalid

    database.get_engine()
    if problem := stored_name_problem(os.environ.get("OIDC_ISSUER", "")):
        raise StoredNameInvalid(f"OIDC_ISSUER {problem}")
    for name in role_names:
        if isinstance(name, str) and (problem := stored_name_problem(name)):
            raise StoredNameInvalid(f"Role name {problem}")


def startup_roles() -> list[dict]:
    """Check the effective startup snapshot against what the database can store."""
    from another_s3_manager.config import load_config

    roles = load_config(force_reload=True).get("roles", [])
    check_startup_names(role.get("name") for role in roles)
    return roles


def _user_to_dict(user: User | Row, grants: list[str] | None = None) -> Dict[str, Any]:
    """Render a User row to the dict shape that the rest of the app expects."""
    return {
        "id": user.id,
        "username": user.username,
        "password_hash": user.password_hash,
        "is_admin": user.is_admin,
        "auth_source": user.auth_source,
        "is_disabled": user.is_disabled,
        "auth_generation": user.auth_generation,
        "session_epoch": user.session_epoch,
        "sso_authz_valid_until": user.sso_authz_valid_until,
        "mapping_mode_applied": user.mapping_mode_applied,
        "allowed_roles": _grant_names(user) if grants is None else grants,
        "theme": user.theme,
        "default_role": user.default_role,
        "must_change_password": user.must_change_password,
        "password_set_via": user.password_set_via,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _refuse_before_legacy_adoption(session) -> None:
    """Never create an admin while users.json waits: the import runs only into an empty table.

    A second process (a console command) can get here before the server imported the file.
    Only SQLite imports it, so a leftover file next to a server database means nothing.
    """
    if (
        session.get_bind().dialect.name == "sqlite"
        and session.scalar(select(User.id).limit(1)) is None
        and get_users_file().exists()
    ):
        raise AccessDenied(
            "LEGACY_ACCOUNTS_PENDING",
            "The accounts in users.json are not imported yet. Start ASM once to import them, then try again.",
        )


def _seed_default_admin_if_empty(session, password_hash: str) -> Optional[User]:
    """Recheck emptiness under the writer lock after hashing outside it."""
    if session.scalar(select(User.id).limit(1)) is not None:
        return None
    _refuse_before_legacy_adoption(session)
    admin = User(
        username="admin",
        password_hash=password_hash,
        is_admin=True,
        theme="auto",
        must_change_password=False,
        # Bootstrapped from the environment -> ADMIN_PASSWORD keeps governing this
        # password until someone changes it in the UI or via the reset CLI.
        #
        # Note this stamps "env" even when ADMIN_PASSWORD is unset (falls back to
        # DEFAULT_ADMIN_PASSWORD) -- intentional, so an operator who adds ADMIN_PASSWORD
        # to their compose file *after* first boot can still rotate it. Task 3's startup
        # sync MUST condition on `os.getenv("ADMIN_PASSWORD") is not None`, never on the
        # DEFAULT_ADMIN_PASSWORD-fallback value -- otherwise an operator who later removes
        # the var resets the admin password back to the publicly known default.
        password_set_via=PASSWORD_SET_VIA_ENV,
    )
    session.add(admin)
    session.flush()
    return admin


def _admin_password_force_enabled() -> bool:
    """The ONE truthiness rule for ADMIN_PASSWORD_FORCE: "1" / "true" / "yes", case-insensitive.

    Everything else — including "0", "false", "no", "off", "" and any typo — is False. No clever
    parsing: an ADMIN_PASSWORD_FORCE=0 that force-overwrote an admin password would be a vicious
    surprise, so the rule is a closed allow-list. The CLI imports this helper rather than
    re-parsing the variable, so there is exactly one definition of "force is on".
    """
    return os.getenv("ADMIN_PASSWORD_FORCE", "").strip().lower() in ("1", "true", "yes")


def _classify_legacy_admin(password_hash: str, env_password: str) -> tuple[str, bool]:
    """Decide the provenance of a pre-provenance ('unknown') admin row -- but only once it CAN prove one.

    The migration deliberately cannot do this (it must stay deterministic and env-free), so the
    classification lives here, where bcrypt and the environment are both available.

      1. hash verifies against the built-in default -> "env": the row still holds the bootstrap
         password; there is no operator-chosen password to lose.
      2. ADMIN_PASSWORD is absent (or resolves to the built-in default) and the hash does NOT match
         the default -> stay "unknown". There is nothing in the environment to prove or disprove
         "env" with; classifying "ui" here would be permanent and wrong on the strength of an
         environment that said nothing. A later, informed boot (ADMIN_PASSWORD set to something
         else) can bcrypt-*prove* "env" and classify correctly then.
      3. hash verifies against the current ADMIN_PASSWORD -> "env": the stored password IS the env
         value, so it was seeded from env; re-applying it now is a no-op and future rotation works.
      4. otherwise (ADMIN_PASSWORD IS present and matches neither) -> "ui": an unknown, human-chosen
         password. NEVER touch it.

    Failing to "ui" is the safe direction: env stops governing, no password is lost. Staying
    "unknown" is even safer — it costs nothing (an "unknown" row is never acted upon) and preserves
    the option to classify correctly once the environment actually says something.
    ADMIN_PASSWORD_FORCE is the documented way back for an operator who wanted env management
    after all.

    Note: a legacy admin migrated from users.json is stamped "ui" directly by migration.py, not
    "unknown" — this classifier only ever sees rows backfilled by the Alembic migration. That is
    a deliberate split: JSON-origin rows have no reliable way to distinguish "seeded from env" from
    "operator changed it", so migration.py conservatively calls all of them "ui" up front, and this
    function never runs against them.

    Returns (provenance, hash_matches_env_password). The second element is True only when
    provenance was proven "env" via case 3 above (a direct bcrypt match against `env_password`) —
    the caller can then skip re-running that same verify to decide whether a write is needed.
    """
    from another_s3_manager.access.passwords import verify_password

    if verify_password(DEFAULT_ADMIN_PASSWORD, password_hash):
        return PASSWORD_SET_VIA_ENV, False
    if env_password == DEFAULT_ADMIN_PASSWORD:
        return PASSWORD_SET_VIA_UNKNOWN, False
    if verify_password(env_password, password_hash):
        return PASSWORD_SET_VIA_ENV, True
    return PASSWORD_SET_VIA_UI, False


def sync_admin_password_from_env() -> bool:
    """Apply ADMIN_PASSWORD to the 'admin' user when the environment governs its password.

    Runs once per startup (see main.lifespan). Rules:
      - no 'admin' row -> no-op. Startup never creates or resurrects users; the reset_admin_password
        CLI is the explicit tool for that. (The first-boot seed is lazy — it fires from load_users()
        on the first request, and stamps "env".)
      - ADMIN_PASSWORD unset or equal to the built-in default -> no-op, even under FORCE. Applying it
        would DOWNGRADE a deployed password back to a publicly-known default when someone removes the
        variable from their compose file.
      - ADMIN_PASSWORD_FORCE truthy -> apply the env password regardless of provenance (including
        "ui" and "cli"), reset provenance to "env", and log it LOUDLY. This is the operator's explicit
        escape hatch out of any provenance dead-end; it cannot fire by accident because it needs a
        second, purpose-built variable.
      - provenance "unknown" (row predates this feature) -> classify once IF the environment can
        prove something; otherwise stay "unknown" and let a later, more-informed boot classify.
      - provenance "ui"/"cli" -> the operator set this password deliberately. Never touched.
      - provenance "env" and the env value differs from the stored hash -> apply it, and clear
        must_change_password (the operator chose this password; forcing a change would be hostile).

    "Differs from the stored hash" is one bcrypt verify: when provenance is "env", the stored hash IS
    a salted fingerprint of the last-applied env value, so no separate fingerprint column is needed
    (and storing one would be a second place a password could leak from).

    Deliberately NOT subject to the UI password policy (password_min_length etc.): the seeded admin
    password is already exempt from it, and the built-in "change_me_pls" default would itself fail
    a shipped policy — a bootstrap/sync path must never be able to brick startup by rejecting its
    own input. This also means a policy-violating env password lands with must_change_password
    cleared (no forced change at next login), matching the seed's posture.

    A rewrite is a reset by the operator: it revokes the admin's personal MCP tokens. A start
    that finds the password already applied writes and revokes nothing; the writer lock makes
    replicas starting together see each other's write.

    Returns True iff the password was rewritten.
    """
    from another_s3_manager.access.passwords import hash_password, verify_password

    env_password = os.getenv("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD)
    force = _admin_password_force_enabled()

    if force and env_password == DEFAULT_ADMIN_PASSWORD:
        logger.warning(
            "ADMIN_PASSWORD_FORCE is set but ADMIN_PASSWORD is unset (or is the built-in default) — "
            "the force override is IGNORED. Set ADMIN_PASSWORD to the password you want installed."
        )
        force = False

    with write_scope() as session:
        admin = session.execute(select(User).where(User.username == "admin")).scalar_one_or_none()
        if admin is None or admin.auth_source != "local":
            return False

        if force:
            if verify_password(env_password, admin.password_hash):
                # Already matches — nothing to write. Nag: while FORCE stays set, the environment is
                # authoritative and would revert any password later set through the UI.
                admin.password_set_via = PASSWORD_SET_VIA_ENV
                logger.warning(
                    "ADMIN_PASSWORD_FORCE is still set; the admin password already matches ADMIN_PASSWORD. "
                    "Remove ADMIN_PASSWORD_FORCE — while it is set, the environment overrides any password "
                    "set through the UI on every restart."
                )
                return False
            previous = admin.password_set_via
            reset_password(session, admin, hash_password(env_password), PASSWORD_SET_VIA_ENV)
            admin.must_change_password = False
            admin.password_set_via = PASSWORD_SET_VIA_ENV
            logger.warning(
                "ADMIN_PASSWORD_FORCE: OVERWROTE the password of user 'admin' with ADMIN_PASSWORD "
                "(previous provenance: %s; provenance reset to 'env'). Remove ADMIN_PASSWORD_FORCE from "
                "the environment — it is a one-shot override, not a mode.",
                previous,
            )
            return True

        already_synced = False
        if admin.password_set_via == PASSWORD_SET_VIA_UNKNOWN:
            classified, hash_matches_env = _classify_legacy_admin(admin.password_hash, env_password)
            if classified == PASSWORD_SET_VIA_ENV:
                admin.password_set_via = classified
                already_synced = hash_matches_env
                logger.info("Admin password provenance recorded as 'env'; ADMIN_PASSWORD governs it on restart.")
            elif classified == PASSWORD_SET_VIA_UI:
                admin.password_set_via = classified
                logger.warning(
                    "Admin password provenance recorded as 'ui' (the stored password is neither the built-in "
                    "default nor the current ADMIN_PASSWORD). ADMIN_PASSWORD is now ignored for this user — "
                    "change the password in the UI, run 'python -m another_s3_manager.reset_admin_password', "
                    "or set ADMIN_PASSWORD_FORCE=1 once to hand the password back to the environment."
                )
            else:
                # ADMIN_PASSWORD said nothing this boot (unset, or the built-in default), so there is
                # nothing to classify WITH. Leave the row 'unknown' and let a later, informed boot
                # decide -- burning the classification now would permanently strand the likely
                # upgrade path (an operator who set ADMIN_PASSWORD long ago, then dropped it from
                # compose because the docs called it first-boot-only). Say so: the row is inert
                # until then, and silence would make that indistinguishable from working.
                logger.info(
                    "Admin password provenance left as 'unknown': ADMIN_PASSWORD is not set, so there is "
                    "nothing to classify it against. ADMIN_PASSWORD does not govern this user yet — set it "
                    "and restart, and a boot that can prove the match will record the provenance."
                )

        if admin.password_set_via != PASSWORD_SET_VIA_ENV:
            # "ui"/"cli" (or "unknown" that just got classified as "ui" above) is silent by
            # design -- but silent forever, with ADMIN_PASSWORD actually set to something real,
            # is exactly what made a JSON-origin admin (migration.py stamps every imported row
            # "ui", including one still on the built-in default) undiagnosable: the operator sets
            # ADMIN_PASSWORD, restarts, sees no error, and concludes rotation is broken.
            #
            # Narrowed to ADMIN_PASSWORD != the built-in default so the common, unremarkable case
            # (no ADMIN_PASSWORD in the compose file at all, admin password changed through the
            # UI) stays quiet on every boot -- that case needs no explanation and would otherwise
            # make this fire for the majority of "ui" deployments.
            if env_password != DEFAULT_ADMIN_PASSWORD and admin.password_set_via in (
                PASSWORD_SET_VIA_UI,
                PASSWORD_SET_VIA_CLI,
            ):
                logger.info(
                    "ADMIN_PASSWORD is set but does not govern the 'admin' password (provenance: %s) -- "
                    "it was set through the UI, the reset CLI, or migrated from a legacy users.json. "
                    "Set ADMIN_PASSWORD_FORCE=1 once to hand it back to the environment.",
                    admin.password_set_via,
                )
            return False
        if env_password == DEFAULT_ADMIN_PASSWORD:
            return False
        if already_synced or verify_password(env_password, admin.password_hash):
            return False  # env value unchanged since it was last applied

        reset_password(session, admin, hash_password(env_password), PASSWORD_SET_VIA_ENV)
        admin.must_change_password = False
        # Security-relevant event: say WHAT happened, never the password itself.
        logger.warning(
            "Applied ADMIN_PASSWORD from the environment to user 'admin' (password provenance: env). "
            "Change the password in the UI (or via the reset CLI) to make the database authoritative."
        )
        return True


def admin_password_is_default() -> bool:
    """True when the built-in `admin` would sign in with the public default password.

    Checked after `sync_admin_password_from_env`. An empty users table counts too: the lazy
    first-request seed would then create `admin` from ADMIN_PASSWORD or the default.
    Only a local, enabled `admin` matters; one bcrypt verify at most.
    """
    from another_s3_manager.access.passwords import verify_password

    with session_scope() as session:
        admin = session.execute(select(User).where(User.username == "admin")).scalar_one_or_none()
        if admin is None:
            if session.execute(select(User.id).limit(1)).first() is not None:
                return False
            return os.getenv("ADMIN_PASSWORD") in (None, "", DEFAULT_ADMIN_PASSWORD)
        if admin.auth_source != "local" or admin.is_disabled:
            return False
        return verify_password(DEFAULT_ADMIN_PASSWORD, admin.password_hash)


def admin_password_set_via() -> str | None:
    """How the built-in `admin` password was last set ("env", "ui", "cli", "unknown"); None without one."""
    with session_scope() as session:
        return session.execute(select(User.password_set_via).where(User.username == "admin")).scalar_one_or_none()


def reset_admin_password(new_password_hash: str, *, config: Mapping | None = None) -> str:
    """Break-glass reset of the 'admin' user — used by the reset_admin_password CLI.

    Updates the stored hash in place, or creates the user (is_admin=True, no roles) if it was
    deleted. Stamps password_set_via="cli": the ordinary startup env sync will never overwrite it.
    An operator who just recovered access at the console must not have that undone by the next
    `docker compose up -d` — that restart is inevitable, and clobbering the reset would drop them
    back into the lockout this CLI exists to break. (The one thing that CAN override it is an
    explicit ADMIN_PASSWORD_FORCE — a deliberate human act, not a stale variable.)

    Clears must_change_password: the operator chose this password.

    Takes a HASH — plaintext handling (prompting, policy validation, hashing) is the CLI's job.
    Deliberately does not log: the CLI runs in its own process (docker compose exec), so its
    printed output — not container logs — is the audit surface the operator sees.

    `config` is the configuration whose password policy accepted the password.

    A reset revokes the account's personal MCP tokens.

    Returns "updated" or "created".
    """
    with write_scope(config) as session:
        admin = session.execute(select(User).where(User.username == "admin")).scalar_one_or_none()
        if admin is None:
            _refuse_before_legacy_adoption(session)
            session.add(
                User(
                    username="admin",
                    password_hash=new_password_hash,
                    is_admin=True,
                    theme="auto",
                    must_change_password=False,
                    password_set_via=PASSWORD_SET_VIA_CLI,
                )
            )
            return "created"
        if admin.auth_source != "local":
            raise AccessDenied("NO_LOCAL_PASSWORD", "Use --local for an OIDC account")
        reset_password(session, admin, new_password_hash, PASSWORD_SET_VIA_CLI)
        admin.must_change_password = False
        admin.password_set_via = PASSWORD_SET_VIA_CLI
        return "updated"


def load_users() -> Dict[str, Any]:
    """Load all users. If the table is empty, seed a default admin from env."""
    from another_s3_manager.access.passwords import hash_password

    existing = get_all_users()
    if existing:
        return {"users": existing}

    seed_hash = hash_password(os.getenv("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD))
    with write_scope() as session:
        admin = _seed_default_admin_if_empty(session, seed_hash)
        if admin is not None:
            return {"users": [_user_to_dict(admin)]}
        # Another writer populated the table while we were hashing.
        users = session.execute(select(User).options(selectinload(User.roles))).scalars().all()
        return {"users": [_user_to_dict(u) for u in users]}


def count_users() -> int:
    """Number of registered users. Used by the as3m_users gauge."""
    with session_scope() as session:
        return session.execute(select(func.count(User.id))).scalar_one()


def _reconcile_default_role(current: Optional[str], new_roles: List[str]) -> Optional[str]:
    """Return a `default_role` value consistent with `new_roles`.

    If `current` is in `new_roles` (or is None), keep it. Otherwise fall back
    to the first of `new_roles`, or None if the list is empty. Used by both
    `update_user` (single-user kwarg path) and `save_users` (admin bulk-upsert
    path) so a removed allowed_role never leaves a dangling default behind.
    """
    if current is None or current in new_roles:
        return current
    return new_roles[0] if new_roles else None


def count_grants_by_role() -> dict[str, int]:
    """Count users holding each stored role, including missing configuration names."""
    with session_scope() as session:
        return dict(session.execute(select(UserRole.role_name, func.count()).group_by(UserRole.role_name)).all())


def count_role_assignments(role_names: Collection[str]) -> dict[str, tuple[int, int]]:
    """(users with a grant, users with it as their explicit default) per name; names nobody uses are left out.

    What `prune_role_grants_in_transaction` would remove now, for a confirmation.
    """
    names = set(role_names)
    if not names:
        return {}
    with session_scope() as session:

        def count(column) -> dict[str, int]:
            return dict(session.execute(select(column, func.count()).where(column.in_(names)).group_by(column)).all())

        grants, defaults = count(UserRole.role_name), count(User.default_role)
    return {name: (grants.get(name, 0), defaults.get(name, 0)) for name in sorted(grants.keys() | defaults.keys())}


def prune_role_grants_in_transaction(session: Session, role_names: Collection[str]) -> dict[str, int]:
    """Remove named grants and explicit defaults in the caller's transaction; return users per role.

    The one home of the pruning rule. The caller holds `role_grants_lock`, has started the
    write (`database.begin_write`) on `session`, and commits or rolls back; nothing is logged
    here because the caller may still roll back.
    """
    names = set(role_names)
    if not names:
        return {}
    counts = dict(
        session.execute(
            select(UserRole.role_name, func.count()).where(UserRole.role_name.in_(names)).group_by(UserRole.role_name)
        ).all()
    )
    session.execute(delete(UserRole).where(UserRole.role_name.in_(names)))
    session.execute(update(User).where(User.default_role.in_(names)).values(default_role=None))
    return {name: counts.get(name, 0) for name in sorted(names)}


def prune_role_grants(role_names: Collection[str]) -> dict[str, int]:
    """Atomically remove named grants and explicit defaults; leave all other roles alone."""
    if not role_names:
        return {}
    with write_scope() as session:
        result = prune_role_grants_in_transaction(session, role_names)
    for name, count in result.items():
        logger.info("role_grants_pruned role=%s users=%s", name, count)
    return result


def compute_default_role(
    explicit_default: Optional[str],
    allowed_roles: List[str],
) -> Optional[str]:
    """Pick the effective default role for a user.

    Resolution order:
      1. `explicit_default` if it's still in `allowed_roles`
      2. first of `allowed_roles`
      3. None (no allowed roles)
    """
    if explicit_default and explicit_default in allowed_roles:
        return explicit_default
    if allowed_roles:
        return allowed_roles[0]
    return None


def validate_default_role_choice(role: Optional[str], allowed_roles: List[str]) -> None:
    """Raise ValueError if `role` is not None and not in `allowed_roles`.

    Centralises the validation used by `PUT /api/me/default-role` so the
    router stays a thin HTTP wrapper.
    """
    if role is not None and role not in allowed_roles:
        raise ValueError(f"Role '{role}' is not in the allowed roles")


def save_users(users_data: Dict[str, Any]) -> None:
    """Replace the user set with the given list using upsert semantics.

    For each incoming user:
      - If username exists, UPDATE the row in place (preserves id, created_at, bans).
      - If new, INSERT it.
    Users in the DB but absent from the incoming list are DELETED (cascade clears their roles + bans).

    All in a single transaction. This preserves bans and timestamps for unaffected users —
    matching the legacy JSON behavior where save_users only touched users.json.
    """
    incoming: List[Dict[str, Any]] = users_data.get("users", [])
    incoming_by_username = {u["username"]: u for u in incoming}

    with write_scope() as session:
        existing_users = session.execute(select(User).options(selectinload(User.roles))).scalars().all()
        existing_by_username = {u.username: u for u in existing_users}

        # Delete users that are no longer in the incoming list
        for username, user in existing_by_username.items():
            if username not in incoming_by_username:
                session.delete(user)
        session.flush()

        # Upsert: update existing in place, insert new
        for user_dict in incoming:
            existing = existing_by_username.get(user_dict["username"])
            if existing is not None:
                # In-place update preserves id, created_at, and bans (no cascade)
                new_hash = user_dict["password_hash"]
                if new_hash != existing.password_hash:
                    # Fail CLOSED. Every dict reaching save_users round-trips through
                    # load_users() -> _user_to_dict(), so it ALWAYS carries a
                    # password_set_via key -- a value that merely survived the
                    # round-trip is not a statement of intent, it's leftover state.
                    # A hash change is the only reliable signal: it means some HTTP
                    # write-site just mutated this dict in place, and every such site
                    # is UI/admin-driven. env/cli provenance is written through their
                    # own sessions (the seed, Task 3's sync, Task 5's CLI), never
                    # through save_users, so this can never wrongly downgrade them.
                    existing.password_set_via = PASSWORD_SET_VIA_UI
                elif "password_set_via" in user_dict:
                    existing.password_set_via = user_dict["password_set_via"]
                write_password(existing, new_hash, PASSWORD_SET_VIA_UI)
                existing.is_admin = user_dict.get("is_admin", False)
                existing.theme = user_dict.get("theme", "auto")
                if "must_change_password" in user_dict:
                    existing.must_change_password = bool(user_dict["must_change_password"])
                # Replace roles atomically.
                # Flush after clear() so the orphan DELETEs hit the DB before
                # the new INSERTs — otherwise a no-op edit (set Default → clear,
                # or set Default → set Default) collides on the
                # uq_user_role(user_id, role_name) UNIQUE constraint because
                # SQLAlchemy emits INSERTs before processing the orphan-disconnect.
                existing.roles.clear()
                session.flush()
                new_roles = user_dict.get("allowed_roles", [])
                for role_name in new_roles:
                    existing.roles.append(UserRole(role_name=role_name))
                # If the previous default_role is no longer in the new role
                # set, reset to the first of the new set (or None). Matches
                # the behavior of update_user() so admin bulk-upsert doesn't
                # leave dangling defaults behind.
                existing.default_role = _reconcile_default_role(existing.default_role, new_roles)
            else:
                user = User(
                    username=user_dict["username"],
                    password_hash=user_dict["password_hash"],
                    is_admin=user_dict.get("is_admin", False),
                    theme=user_dict.get("theme", "auto"),
                    must_change_password=bool(user_dict.get("must_change_password", False)),
                    password_set_via=user_dict.get("password_set_via", PASSWORD_SET_VIA_UI),
                )
                for role_name in user_dict.get("allowed_roles", []):
                    user.roles.append(UserRole(role_name=role_name))
                session.add(user)


def adopt_legacy_accounts(
    users: Sequence[Mapping[str, Any]], bans: Mapping[str, Mapping[str, Any]], legacy_default_role: str | None
) -> bool:
    """Import the validated content of users.json and bans.json into an empty user table, all or nothing.

    Users, grants, default roles and bans share one transaction: an interruption leaves
    either every account with its ban or none. Returns False, changing nothing, when the
    table already has users.
    """
    with write_scope() as session:
        if session.scalar(select(User.id).limit(1)) is not None:
            return False
        for account in users:
            roles = account["allowed_roles"]
            ban = bans.get(account["username"])
            session.add(
                User(
                    username=account["username"],
                    password_hash=account["password_hash"],
                    is_admin=account["is_admin"],
                    theme=account["theme"],
                    must_change_password=account["must_change_password"],
                    password_set_via=PASSWORD_SET_VIA_UI,
                    default_role=legacy_default_role if legacy_default_role in roles else None,
                    roles=[UserRole(role_name=role) for role in roles],
                    bans=[Ban(**ban)] if ban is not None else [],
                )
            )
        unknown = len(bans.keys() - {account["username"] for account in users})
        if unknown:
            logger.warning("Legacy import: dropped %d ban(s) of users that do not exist", unknown)
        return True


def id_for_username(username: str) -> int | None:
    """PAT management reads the id without materializing a legacy auth generation."""
    with session_scope() as session:
        return session.execute(select(User.id).where(User.username == username)).scalar_one_or_none()


def username_for_id(user_id: int) -> str | None:
    with session_scope() as session:
        return session.execute(select(User.username).where(User.id == user_id)).scalar_one_or_none()


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """Get user by username, or None if not found.

    Eager-loads roles via joinedload (single SQL statement, LEFT OUTER JOIN)
    rather than selectinload — selectinload would still issue a second SELECT
    for the roles batch, which is exactly the extra round trip this is meant
    to remove. This runs on every authenticated request, so without eager
    loading, _user_to_dict()'s access to user.roles would trigger a second,
    lazy SELECT on every call.
    """
    with write_scope() as session:
        user = (
            session.execute(select(User).options(joinedload(User.roles)).where(User.username == username))
            .unique()
            .scalar_one_or_none()
        )
        return _user_to_dict(materialize_generation(session, user)) if user else None


# Every account column with one grant per row (None without any), built once: it runs before every S3 request.
_ACCOUNT_BY_ID = (
    select(*User.__table__.columns, UserRole.role_name)
    .outerjoin(UserRole, UserRole.user_id == User.id)
    .where(User.id == bindparam("account_id"))
)


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """Look up the account behind a running operation by immutable database identity.

    Runs before every S3 request: one statement reads the account with its grants, and only a
    legacy row takes the writer lock, to get its generation.
    """
    with session_scope() as session:
        rows = session.execute(_ACCOUNT_BY_ID, {"account_id": user_id}).all()
    if not rows:
        return None
    if rows[0].auth_generation is not None:
        return _user_to_dict(rows[0], sorted(row.role_name for row in rows if row.role_name is not None))
    with write_scope() as session:
        user = session.get(User, user_id)
        return _user_to_dict(materialize_generation(session, user)) if user else None


def get_all_users() -> List[Dict[str, Any]]:
    """Read all users. Does NOT seed — read operations are pure reads."""
    with session_scope() as session:
        users = session.execute(select(User).options(selectinload(User.roles))).scalars().all()
        return [_user_to_dict(u) for u in users]


def get_users_for_admin() -> List[Dict[str, Any]]:
    """Return users with id included for admin API responses. Does NOT seed."""
    with session_scope() as session:
        users = session.execute(select(User).options(selectinload(User.roles))).scalars().all()
        return [
            {
                "id": u.id,
                "username": u.username,
                "is_admin": u.is_admin,
                "auth_source": u.auth_source,
                "is_disabled": u.is_disabled,
                "mapping_mode_applied": u.mapping_mode_applied,
                "created_at": u.created_at.isoformat() if u.created_at else None,
                "allowed_roles": _grant_names(u),
            }
            for u in users
        ]


def create_user(
    username: str,
    password_hash: str,
    is_admin: bool = False,
    allowed_roles: Optional[List[str]] = None,
    must_change_password: bool = True,
    password_set_via: str = PASSWORD_SET_VIA_UI,
    config: Mapping | None = None,
) -> Dict[str, Any]:
    """Create a single user. Does NOT seed default admin (that's load_users's job).

    Single-allowed-role users get `default_role` auto-set to that role — the
    picker would be degenerate otherwise. Multi-role users start with
    default_role=NULL; the computed fallback (first of allowed_roles) applies
    until they pick explicitly.

    `must_change_password` defaults to True (paranoid default — admin generated
    the password, user must change it on first login). Admin can opt out via
    the UserDrawer checkbox or by passing False explicitly. The seed admin
    bootstrap path (_seed_default_admin_if_empty) bypasses this with False.

    `config` is the configuration the grants and the password were checked against.
    """
    validate_new_username(username)
    with write_scope(config) as session:
        existing = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if existing:
            raise ValueError(f"User {username} already exists")

        roles = list(allowed_roles or [])
        auto_default = roles[0] if len(roles) == 1 else None

        user = User(
            username=username,
            password_hash=password_hash,
            is_admin=is_admin,
            theme="auto",
            default_role=auto_default,
            must_change_password=must_change_password,
            password_set_via=password_set_via,
        )
        for role_name in roles:
            user.roles.append(UserRole(role_name=role_name))
        session.add(user)
        session.flush()
        return _user_to_dict(user)


def update_user(username: str, **kwargs: Any) -> Dict[str, Any]:
    """Update user properties. Raises ValueError if the user doesn't exist.

    `default_role`:
      - explicit: pass `default_role=<role>` or `default_role=None`
      - implicit reset: if `allowed_roles` changes such that the current
        default is no longer in the new set, reset to the first of the new
        set (or NULL if the new set is empty)

    `config` is the configuration the changes were checked against, if any.
    """
    config = kwargs.pop("config", None)
    with nullcontext(kwargs.pop("_session")) if "_session" in kwargs else write_scope(config) as session:
        user = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if not user:
            raise ValueError(f"User {username} not found")

        if "password_hash" in kwargs:
            new_hash = kwargs["password_hash"]
            # Mirrors save_users()'s hash-VALUE comparison (not its branch shape): provenance only moves
            # when the HASH VALUE actually changes, never on the mere presence of a
            # password_hash kwarg. This matters because a future refactor of the admin
            # update route as `update_user(username, **user_dict)` -- where user_dict
            # round-trips through load_users()/_user_to_dict() -- would always carry the
            # (possibly unchanged) password_hash. Stamping on presence would silently
            # flip an "env"-governed admin to "ui" on every no-op edit, permanently
            # killing ADMIN_PASSWORD rotation for that admin.
            if new_hash != user.password_hash:
                # Safety net (fails CLOSED): a password write with no stated provenance is
                # assumed human-driven, so the startup env sync will never overwrite it.
                # Callers that mean something else (the seed, the CLI) pass password_set_via.
                #
                # No standalone `elif "password_set_via" in kwargs` branch here on purpose:
                # a value-only stamp with no accompanying password_hash change has no real
                # caller today, and it would be a dormant fail-open -- a future
                # `update_user(username, **user_dict)` could carry a stale round-tripped
                # "env"/"cli" through it without ever proving a password actually changed.
                # If Task 3/5 need to set provenance without touching the hash, they should
                # write it directly (or extend this call explicitly, not resurrect this elif).
                user.password_set_via = kwargs.get("password_set_via", PASSWORD_SET_VIA_UI)
            write_password(user, new_hash, kwargs.get("password_set_via", PASSWORD_SET_VIA_UI))
        if "is_disabled" in kwargs:
            if kwargs["is_disabled"] and not user.is_disabled:
                user.session_epoch += 1
            user.is_disabled = kwargs["is_disabled"]
        if "is_admin" in kwargs:
            user.is_admin = kwargs["is_admin"]
        if "theme" in kwargs:
            user.theme = kwargs["theme"]
        if "must_change_password" in kwargs:
            user.must_change_password = bool(kwargs["must_change_password"])
        if "default_role" in kwargs:
            user.default_role = kwargs["default_role"]
        if "allowed_roles" in kwargs:
            new_roles = list(kwargs["allowed_roles"])
            # Flush after clear() so the orphan DELETEs hit the DB before the new
            # INSERTs — otherwise re-setting the same role(s) (a no-op edit, or any
            # edit that keeps a role in the set) collides on the
            # uq_user_role(user_id, role_name) UNIQUE constraint, because SQLAlchemy
            # emits INSERTs before processing the orphan-disconnect. Same fix as
            # save_users()'s bulk-upsert path.
            user.roles.clear()
            session.flush()
            for role_name in new_roles:
                user.roles.append(UserRole(role_name=role_name))
            user.default_role = _reconcile_default_role(user.default_role, new_roles)

        session.flush()
        return _user_to_dict(user)


def delete_user(username: str) -> None:
    """Delete a user (no-op if missing). Cascades to roles and bans."""
    with write_scope() as session:
        user = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if user:
            session.delete(user)


def load_bans() -> Dict[str, Any]:
    """Return a snapshot of active bans. Only writers remove expired rows."""
    with session_scope() as session:
        rows = session.execute(
            select(Ban, User.username).join(User, Ban.user_id == User.id).where(Ban.banned_until > time.time())
        )
        return {
            username: {"banned_until": ban.banned_until, "banned_at": ban.banned_at, "reason": ban.reason}
            for ban, username in rows
        }


def _purge_expired_bans(session) -> None:
    session.execute(delete(Ban).where(Ban.banned_until <= time.time()))


def ban_user(
    username: str, banned_until: float, banned_at: float, reason: str
) -> Literal["banned", "admin", "missing"]:
    """Apply a ban to the current non-admin owner of the username."""
    with write_scope() as session:
        _purge_expired_bans(session)
        user = session.execute(select(User.id, User.is_admin).where(User.username == username)).one_or_none()
        if user is None:
            return "missing"
        if user.is_admin:
            return "admin"
        ban = session.scalar(select(Ban).where(Ban.user_id == user.id))
        if ban is None:
            ban = Ban(user_id=user.id)
            session.add(ban)
        ban.banned_until = banned_until
        ban.banned_at = banned_at
        ban.reason = reason
        return "banned"


def unban_user(username: str) -> bool:
    """Return True only when this operation removed an active ban."""
    with write_scope() as session:
        _purge_expired_bans(session)
        user_id = select(User.id).where(User.username == username).scalar_subquery()
        result = session.execute(
            delete(Ban).where(Ban.user_id == user_id), execution_options={"synchronize_session": False}
        )
        return result.rowcount == 1


def save_bans(bans_data: Dict[str, Any]) -> None:
    """Replace all bans for legacy JSON import and compatibility callers only."""
    with write_scope() as session:
        # Wipe existing bans
        for b in session.execute(select(Ban)).scalars().all():
            session.delete(b)
        session.flush()

        for username, ban_dict in bans_data.items():
            user = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if user is None:
                logger.warning(
                    "save_bans: dropped ban for unknown user %r (FK constraint requires existing user)",
                    username,
                )
                continue
            session.add(
                Ban(
                    user_id=user.id,
                    banned_until=ban_dict.get("banned_until", 0),
                    banned_at=ban_dict.get("banned_at", time.time()),
                    reason=ban_dict.get("reason"),
                )
            )


def get_available_roles() -> List[str]:
    """Get list of available role names from config."""
    # Import here to avoid circular dependency
    try:
        from another_s3_manager.config import load_config

        config = load_config(force_reload=False)
        return [role.get("name") for role in config.get("roles", []) if role.get("name")]
    except ImportError:
        return []
