"""Password policy enforcement, hashing and historical fallback behavior."""

import logging

from passlib.context import CryptContext

from another_s3_manager import utils
from another_s3_manager.access.errors import AccessDenied

logger = logging.getLogger("another_s3_manager.auth")

# Initialize password context with bcrypt, fallback to pbkdf2_sha256 if bcrypt fails
try:
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
except Exception as e:
    print(f"Warning: bcrypt initialization failed: {e}. Using pbkdf2_sha256 instead.")
    pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def validate_policy_settings(candidate: dict, old: dict) -> None:
    """Normalize submitted requirements and preserve existing non-null omissions."""
    for field in (
        "password_min_length",
        "password_min_uppercase",
        "password_min_lowercase",
        "password_min_digits",
        "password_min_special",
    ):
        if field not in candidate:
            if old.get(field) is not None:
                candidate[field] = old[field]
            continue
        try:
            value = int(candidate[field])
        except (ValueError, TypeError):
            raise ValueError(f"{field} must be an integer") from None
        if not 0 <= value <= 50:
            raise ValueError(f"{field} must be between 0 and 50")
        candidate[field] = value


def require_password_policy(password: str, policy: dict, *, report_failures: bool = True) -> None:
    """Enforce the given requirements without exposing the password in a denial."""
    failures = utils.validate_password(password, policy)
    if failures:
        details = {"failed_requirements": failures} if report_failures else {}
        raise AccessDenied("password_policy", "Password does not meet policy", details)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    try:
        # Truncate password if too long for bcrypt
        password_bytes = plain_password.encode("utf-8")
        if len(password_bytes) > 72:
            plain_password = password_bytes[:72].decode("utf-8", errors="ignore")
        return pwd_context.verify(plain_password, hashed_password)
    except Exception as primary_exc:
        # Try pbkdf2_sha256 fallback before giving up — historical migration path.
        try:
            pwd_context_fallback = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
            return pwd_context_fallback.verify(plain_password, hashed_password)
        except Exception as fallback_exc:
            # Both schemes failed — the hash is likely corrupted. Return False so
            # the user gets a normal "wrong password" response, but warn so
            # operators can spot data corruption in the logs.
            logger.warning(
                "verify_password: both bcrypt and pbkdf2_sha256 raised; treating as failure (primary=%s, fallback=%s)",
                primary_exc,
                fallback_exc,
            )
            return False


_dummy_hash: str | None = None


def verify_dummy_password(plain_password: str) -> None:
    """Spend the same hashing work as a real check when there is no hash to check.

    The sign-in door refuses unknown, banned and ineligible accounts without a stored
    hash to verify; answering faster there would reveal which usernames exist.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("not-a-real-password")
    verify_password(plain_password, _dummy_hash)


def hash_password(password: str) -> str:
    """Hash a password."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        password = password_bytes[:72].decode("utf-8", errors="ignore")

    try:
        return pwd_context.hash(password)
    except ValueError as e:
        if "password cannot be longer than 72 bytes" in str(e):
            pwd_context_fallback = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
            return pwd_context_fallback.hash(password)
        raise
