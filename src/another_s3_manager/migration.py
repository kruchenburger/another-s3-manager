"""One-shot import of the legacy JSON accounts into SQLite. Runs at startup if needed."""

import json
import logging
import math
import time
from dataclasses import dataclass, field
from pathlib import Path

from another_s3_manager.access import adopt_legacy_accounts
from another_s3_manager.constants import get_bans_file, get_users_file
from another_s3_manager.users import count_users

logger = logging.getLogger(__name__)


class LegacyAccountsInvalid(ValueError):
    """Names the file and the field at fault, never a stored value."""


@dataclass(frozen=True)
class LegacyAccounts:
    """Validated accounts, in the shape `access.adopt_legacy_accounts` takes."""

    users: list[dict] = field(default_factory=list)
    bans: dict[str, dict] = field(default_factory=dict)


def _read_user(raw: object, where: str) -> dict:
    def value(name: str, kind: type, default):
        found = raw.get(name)
        found = default if found is None else found
        if not isinstance(found, kind):
            raise LegacyAccountsInvalid(f"{where}: {name} is missing or has the wrong type")
        return found

    if not isinstance(raw, dict):
        raise LegacyAccountsInvalid(f"{where} is not an object")
    user = {
        "username": value("username", str, None),
        "password_hash": value("password_hash", str, None),
        "is_admin": value("is_admin", bool, False),
        "theme": value("theme", str, "auto"),
        "must_change_password": value("must_change_password", bool, False),
        # A repeated name is one grant.
        "allowed_roles": list(dict.fromkeys(_role_names(value("allowed_roles", list, []), where))),
    }
    if not user["username"]:
        raise LegacyAccountsInvalid(f"{where}: username is empty")
    return user


def _role_names(roles: list, where: str) -> list[str]:
    if not all(isinstance(role, str) for role in roles):
        raise LegacyAccountsInvalid(f"{where}: allowed_roles must hold names only")
    return roles


def _read_ban(raw: object, where: str) -> dict:
    if not isinstance(raw, dict):
        raise LegacyAccountsInvalid(f"{where} is not an object")
    ban = {"banned_until": raw.get("banned_until"), "banned_at": raw.get("banned_at", time.time())}
    for name, moment in ban.items():
        if isinstance(moment, bool) or not isinstance(moment, int | float) or not math.isfinite(moment):
            raise LegacyAccountsInvalid(f"{where}: {name} is not a time")
    reason = raw.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise LegacyAccountsInvalid(f"{where}: reason is not text")
    return {**ban, "reason": reason}


def _user_list(data: object) -> list:
    """The raw users. Only an empty object or an empty list of users means no accounts, as in 1.8."""
    if isinstance(data, dict):
        users = data.get("users") if data else []
        if isinstance(users, list):
            return users
    raise LegacyAccountsInvalid("users.json has no list of users")


def read_legacy_accounts() -> LegacyAccounts:
    """Read and validate both files before anything is written; missing files mean no accounts.

    Raises json.JSONDecodeError or LegacyAccountsInvalid (both ValueError), or OSError.
    """
    users_file, bans_file = get_users_file(), get_bans_file()
    users, bans = [], {}
    if users_file.exists():
        raw_users = _user_list(json.loads(users_file.read_text(encoding="utf-8")))
        users = [_read_user(raw, f"users.json, user {i}") for i, raw in enumerate(raw_users, 1)]
        if len({user["username"] for user in users}) != len(users):
            raise LegacyAccountsInvalid("users.json names the same user twice")
    if bans_file.exists():
        data = json.loads(bans_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise LegacyAccountsInvalid("bans.json is not an object")
        bans = {name: _read_ban(raw, f"bans.json, ban {i}") for i, (name, raw) in enumerate(data.items(), 1)}
    return LegacyAccounts(users, bans)


def _backup_file(path: Path) -> None:
    """Rename path to path.migrated.bak. Idempotent: appends counter if backup exists."""
    backup = path.with_suffix(path.suffix + ".migrated.bak")
    if backup.exists():
        # Already backed up once — append a counter
        i = 2
        while True:
            alt = path.with_suffix(f"{path.suffix}.migrated.bak.{i}")
            if not alt.exists():
                backup = alt
                break
            i += 1
    path.rename(backup)
    logger.info("Migration: renamed %s → %s", path.name, backup.name)


def _nothing_to_import() -> tuple[int, str] | None:
    """Why no account waits in users.json or bans.json, as a log level and a message. None: some do."""
    if not get_users_file().exists() and not get_bans_file().exists():
        return logging.INFO, "Migration: no JSON files found, nothing to migrate."

    from another_s3_manager import database

    if database.get_engine().dialect.name != "sqlite":
        return logging.WARNING, (
            "users.json / bans.json found, but they are imported only into SQLite. "
            "Start ASM once without DATABASE_URL to import them, then run: asm db copy"
        )
    if count_users():
        # Includes a file whose rename failed after an earlier import: its accounts are in use
        # and may have changed since, so the files are never read again.
        return logging.INFO, "Migration: DB already has users, skipping JSON import."
    return None


def legacy_accounts_wait() -> bool:
    """Whether the accounts of 1.x are still to be adopted from the JSON files."""
    return _nothing_to_import() is None


def migrate_json_if_needed() -> None:
    """Import users.json and bans.json into a SQLite database that has no users yet.

    Both files are validated first and written in one transaction; they are renamed only
    after the commit. An interruption therefore repeats the whole import or none of it.
    Raises when nothing could be imported: the caller must not start serving.
    """
    users_file = get_users_file()
    bans_file = get_bans_file()

    if (reason := _nothing_to_import()) is not None:
        logger.log(*reason)
        return

    from another_s3_manager.config import load_config

    accounts = read_legacy_accounts()
    logger.info("Migration: importing users from %s", users_file)
    if not adopt_legacy_accounts(accounts.users, accounts.bans, load_config().get("default_role")):
        logger.info("Migration: another process added users first, skipping JSON import.")
        return

    for path in (users_file, bans_file):
        if not path.exists():
            continue
        try:
            _backup_file(path)
        except OSError as error:
            if not accounts.users:
                raise
            logger.warning(
                "Migration: %s is imported but could not be renamed (%s). It is not read again; remove it.",
                path.name,
                type(error).__name__,
            )

    logger.info("Migration: complete.")
