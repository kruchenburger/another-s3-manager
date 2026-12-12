"""Transport-independent HS256 session signing and decoding."""

import logging
import os
import re
import secrets
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Optional

from jose import JWTError, jwt

from another_s3_manager import constants
from another_s3_manager.constants import ACCESS_TOKEN_EXPIRE_MINUTES, JWT_ALGORITHM

logger = logging.getLogger(__name__)

JWT_SECRET_FILE_NAME = "jwt_secret"
# Placeholders shipped in the docs and templates (the old README, docker-compose.example.yml,
# .env.example): a deployment that copied one verbatim signs sessions with a public key.
PLACEHOLDER_SECRETS = frozenset(
    {"your-secret-key-change-in-production", "change-me-to-a-long-random-secret", "PASTE_GENERATED_KEY_HERE"}
)
_generated_secrets: dict[str, str] = {}
_generated_lock = threading.Lock()


def get_jwt_secret_key() -> str:
    """The HS256 signing key: JWT_SECRET_KEY when set, else one generated once under DATA_DIR.

    An explicit value always wins. Without one, 48 random bytes are written once to
    `<DATA_DIR>/jwt_secret` (mode 0600, created exclusively) and reused on every restart.
    Raises ValueError for a shipped placeholder (in the variable or the file), when the data
    directory can't be resolved, or when the file can't be created or read.
    """
    jwt_secret_key = os.getenv("JWT_SECRET_KEY", None)
    if jwt_secret_key and jwt_secret_key.strip():
        if jwt_secret_key.strip() in PLACEHOLDER_SECRETS:
            raise ValueError("JWT_SECRET_KEY is a documented placeholder; set a random value or unset it")
        return jwt_secret_key
    return _generated_jwt_secret(_secret_dir() / JWT_SECRET_FILE_NAME)


def _secret_dir() -> Path:
    """DATA_DIR, else config.json's data_dir; never a silent fallback when the config can't be read.

    constants.get_data_dir() swallows config errors and falls back to another directory, which
    would mint a second key (and end every session) whenever config.json is briefly broken.
    """
    if not os.getenv("DATA_DIR"):
        from another_s3_manager import config as config_module  # lazy: config imports Access

        try:
            config_module.load_config(force_reload=False)
        except Exception as error:
            raise ValueError(
                "JWT_SECRET_KEY is not set and config.json could not be read to find the data directory "
                f"({error.__class__.__name__}: {error}); fix config.json, or set DATA_DIR or JWT_SECRET_KEY"
            ) from None
    return constants.get_data_dir()


def _generated_jwt_secret(path: Path) -> str:
    key = str(path)
    cached = _generated_secrets.get(key)
    if cached:
        return cached
    with _generated_lock:
        cached = _generated_secrets.get(key)
        if cached:
            return cached
        try:
            if not path.exists():
                _create_secret_file(path)
            value = path.read_text(encoding="utf-8").strip()
        except OSError as error:
            raise ValueError(
                f"JWT_SECRET_KEY is not set and the signing key file {path} could not be created or read "
                f"({error.strerror or error.__class__.__name__})"
            ) from None
        regenerate = f"delete {path} to generate a new key (existing sessions will be signed out)"
        if len(value) < 32:
            raise ValueError(
                f"JWT_SECRET_KEY is not set and the signing key file {path} is empty or too short; {regenerate}"
            )
        if value in PLACEHOLDER_SECRETS:
            raise ValueError(f"the signing key file {path} holds a documented placeholder; {regenerate}")
        _generated_secrets[key] = value
        return value


def _create_secret_file(path: Path) -> bool:
    """Publish a fresh key atomically: the final name never holds a partial key.

    The key is written and fsynced to a private temp file (O_EXCL, 0600) in the same
    directory, then hard-linked to the final name, which fails if another process already
    published its complete key. False when another process won.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(48)
    temporary = path.parent / f".jwt_secret-{secrets.token_hex(8)}.tmp"
    try:
        _write_exclusive(temporary, value)
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False  # another process won the race; its complete key is the one to use
        except OSError:
            # Hard links unsupported (some network or FAT filesystems).
            if not _publish_without_link(temporary, path, value):
                return False
    finally:
        temporary.unlink(missing_ok=True)
    logger.warning(
        "JWT_SECRET_KEY is not set; generated a signing key in %s. Keep DATA_DIR on a persistent volume "
        "(or set JWT_SECRET_KEY): otherwise every session ends when the container is recreated.",
        path,
    )
    return True


def _write_exclusive(path: Path, value: str) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(value)
        handle.flush()
        os.fsync(handle.fileno())


def _publish_without_link(temporary: Path, path: Path, value: str) -> bool:
    """Exclusive fallback without hard links. False when the final name already exists."""
    try:
        if os.name == "nt":
            os.rename(temporary, path)  # atomic, and refuses an existing target on Windows
        else:
            # No exclusive rename in the standard library: create exclusively and write; a
            # crash here leaves a short file that the reader refuses with the delete hint.
            _write_exclusive(path, value)
    except FileExistsError:
        return False
    return True


def generate_csrf_token() -> str:
    """Generate a secure CSRF token."""
    return secrets.token_urlsafe(32)


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT access token with CSRF token."""
    to_encode = data.copy()
    # Add CSRF token to JWT
    if "csrf_token" not in to_encode:
        to_encode["csrf_token"] = generate_csrf_token()
    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, get_jwt_secret_key(), algorithm=JWT_ALGORITHM)
    return encoded_jwt


def decode_session_payload(token: str) -> Optional[Dict[str, Any]]:
    """Decode only the credential, without reading account state."""
    if not token:
        return None
    secret = get_jwt_secret_key()
    try:
        return jwt.decode(token, secret, algorithms=["HS256"])
    except (JWTError, TypeError, ValueError):
        # python-jose can raise TypeError for malformed numeric claim containers.
        # Configuration errors above remain visible instead of becoming a 401.
        return None


def validate_lifetime_minutes(value=None):
    """None inherits the configured local TTL; invalid values never fall back."""
    if value is None:
        # Empty counts as unset, like constants.py: compose "${VAR:-}" yields "".
        raw = os.environ.get("JWT_ACCESS_TOKEN_EXPIRE_MINUTES") or "180"
        try:
            if not re.fullmatch(r"[0-9]+", raw):
                raise ValueError("Invalid decimal lifetime")
            value = int(raw)
        except (ValueError, TypeError):
            raise ValueError("Invalid session lifetime") from None
    if type(value) is not int or not 1 <= value <= 10080:
        raise ValueError("Session lifetime must be an integer between 1 and 10080")
    return value


def issue_session(principal, *, method: str, lifetime_minutes: int) -> str:
    lifetime = validate_lifetime_minutes(lifetime_minutes)
    if method not in {"pwd", "oidc"}:
        raise ValueError("Unknown authentication method")
    user = principal.user
    now = int(datetime.now(UTC).timestamp())
    return jwt.encode(
        {
            "sub": principal.username,
            "uid": principal.id,
            "ugen": user["auth_generation"],
            "sv": user["session_epoch"],
            "amr": method,
            "sid": secrets.token_urlsafe(16),
            "csrf_token": generate_csrf_token(),
            "iat": now,
            "exp": now + lifetime * 60,
        },
        get_jwt_secret_key(),
        algorithm="HS256",
    )


def required_session_payload(token):
    payload = decode_session_payload(token)
    if payload is None:
        return None
    if any(
        not isinstance(payload.get(key), str) or not payload[key] for key in ("sub", "ugen", "csrf_token", "sid", "amr")
    ):
        return None
    if any(type(payload.get(key)) is not int for key in ("uid", "sv", "iat", "exp")):
        return None
    if payload["uid"] <= 0 or payload["sv"] < 0 or payload["amr"] not in {"pwd", "oidc"}:
        return None
    if payload["iat"] > int(datetime.now(UTC).timestamp()) or payload["exp"] <= payload["iat"]:
        return None
    return payload
