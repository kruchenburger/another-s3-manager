"""
Application constants and configuration
"""

import json
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# File paths
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
LEGACY_CONFIG_FILE = BASE_DIR / "config.json"


def _resolve_config_file() -> Path:
    """Pick config.json: S3_FILE_MANAGER_CONFIG, else the legacy package-dir file.

    The image sets S3_FILE_MANAGER_CONFIG=/app/data/config.json (ASM-67). A
    deployment that mounted its config at the old default (the package dir)
    without setting the variable must not silently start with no roles: when
    the configured file is missing but the legacy one exists, use the legacy
    file. run_startup_tasks() logs a warning about it (see legacy_config_in_use).
    """
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    if not configured:
        return LEGACY_CONFIG_FILE
    path = Path(configured)
    if not path.exists() and LEGACY_CONFIG_FILE.exists():
        return LEGACY_CONFIG_FILE
    return path


CONFIG_FILE = _resolve_config_file()


def legacy_config_in_use() -> bool:
    """True when S3_FILE_MANAGER_CONFIG is set but the legacy file was chosen."""
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    return bool(configured) and CONFIG_FILE == LEGACY_CONFIG_FILE and Path(configured) != LEGACY_CONFIG_FILE


# Application metadata
APP_NAME = "Another S3 Manager"
APP_DESCRIPTION = "Lightweight S3 file management interface"
APP_VERSION = os.environ.get("APP_VERSION", "dev")


def get_data_dir() -> Path:
    """
    Get the data directory for users.json and bans.json.
    Checks environment variable DATA_DIR first, then config.json, then defaults to BASE_DIR.
    """
    # Check environment variable first
    env_data_dir = os.getenv("DATA_DIR")
    if env_data_dir:
        data_dir = Path(env_data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir

    # Check config.json
    try:
        from another_s3_manager.config import load_config

        config = load_config(force_reload=False)
        config_data_dir = config.get("data_dir")
        if config_data_dir:
            data_dir = Path(config_data_dir)
            data_dir.mkdir(parents=True, exist_ok=True)
            return data_dir
    except (ImportError, Exception):
        pass

    return _default_data_dir(create=True)


def _default_data_dir(*, create: bool) -> Path:
    # An explicitly placed config file marks the data location: keep the DB next
    # to it. The image sets S3_FILE_MANAGER_CONFIG=/app/data/config.json, so a
    # plain `docker run -v ...:/app/data` persists everything (ASM-67). DATA_DIR
    # and config `data_dir` above still win.
    # The *configured* path is used, not the resolved one: with the legacy
    # fallback active CONFIG_FILE sits in the package dir, which the image keeps
    # root-owned. A read-only config dir (ConfigMap) is skipped the same way.
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    if configured:
        candidates = [Path(configured).parent, IMAGE_DATA_DIR, BASE_DIR]
        usable = _usable_dir if create else _can_use_dir
        for candidate in candidates:
            if usable(candidate):
                if create and candidate != candidates[0]:
                    logger.warning(
                        "Data directory %s (next to S3_FILE_MANAGER_CONFIG) is not writable; using %s. "
                        "Set DATA_DIR to a writable, persistent directory.",
                        candidates[0],
                        candidate,
                    )
                return candidate
        if create:
            logger.error("No writable data directory found; set DATA_DIR to a writable, persistent directory.")
        return candidates[0]

    # Default to BASE_DIR
    return BASE_DIR


# The image's writable data dir (Dockerfile: chown app /app/data).
IMAGE_DATA_DIR = Path("/app/data")


def _can_use_dir(path: Path) -> bool:
    """Check the closest existing parent without creating a directory."""
    while not path.exists() and path.parent != path:
        path = path.parent
    return path.is_dir() and os.access(path, os.W_OK)


def _usable_dir(path: Path) -> bool:
    """Create the directory if needed and report whether this process can write to it."""
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    return path.is_dir() and os.access(path, os.W_OK)


def get_users_file() -> Path:
    """Get the path to users.json file."""
    return get_data_dir() / "users.json"


def get_bans_file() -> Path:
    """Get the path to bans.json file."""
    return get_data_dir() / "bans.json"


_DB_FILENAME = "another_s3_manager.db"


def peek_db_path() -> Path:
    """Resolve the default SQLite file without publishing config or creating directories."""
    if directory := os.getenv("DATA_DIR"):
        return Path(directory) / _DB_FILENAME
    try:
        with CONFIG_FILE.open(encoding="utf-8") as stream:
            config = json.load(stream)
    except (OSError, ValueError):
        config = {}
    if isinstance(config, dict) and isinstance(directory := config.get("data_dir"), str) and directory:
        return Path(directory) / _DB_FILENAME
    return _default_data_dir(create=False) / _DB_FILENAME


def get_db_path() -> Path:
    """Get the SQLite DB file path. Lives next to users.json/bans.json under DATA_DIR."""
    return get_data_dir() / _DB_FILENAME


# SQLite journal mode (see database.py's connect listener for where this is applied).
# Default "wal": readers are never blocked by an in-flight writer (and vice versa),
# which matters a lot now that boto3 calls — and the DB writes around them — run on
# up to ~40 concurrent worker threads.
#
# WAL's -wal/-shm sidecar files need real POSIX locking and mmap support, which some
# network filesystems (NFS, SMB) and Docker Desktop bind mounts on Windows/macOS do not
# reliably provide — on those, WAL can silently corrupt the database. Operators whose
# DATA_DIR lives on such a filesystem should set SQLITE_JOURNAL_MODE=delete to keep
# SQLite's traditional rollback-journal mode instead.
_valid_journal_modes = ("wal", "delete")
SQLITE_JOURNAL_MODE = os.getenv("SQLITE_JOURNAL_MODE", "wal").strip().lower()
if SQLITE_JOURNAL_MODE not in _valid_journal_modes:
    logger.warning(
        "Invalid SQLITE_JOURNAL_MODE=%r (expected one of %s) — falling back to 'wal'.",
        SQLITE_JOURNAL_MODE,
        _valid_journal_modes,
    )
    SQLITE_JOURNAL_MODE = "wal"


# Security settings
JWT_ALGORITHM = "HS256"
# JWT token expiration - can be overridden by JWT_ACCESS_TOKEN_EXPIRE_MINUTES env var
DEFAULT_JWT_EXPIRE_MINUTES = 60 * 3  # 3 hours default
_env_jwt_expire = os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES")
# An invalid value falls back silently here: main.py validates the lifetime at startup
# and refuses to start with the reason, so a "using default" warning would contradict it.
if _env_jwt_expire:
    try:
        ACCESS_TOKEN_EXPIRE_MINUTES = int(_env_jwt_expire)
        if ACCESS_TOKEN_EXPIRE_MINUTES < 1:
            ACCESS_TOKEN_EXPIRE_MINUTES = DEFAULT_JWT_EXPIRE_MINUTES
    except ValueError:
        ACCESS_TOKEN_EXPIRE_MINUTES = DEFAULT_JWT_EXPIRE_MINUTES
else:
    ACCESS_TOKEN_EXPIRE_MINUTES = DEFAULT_JWT_EXPIRE_MINUTES

# The built-in default admin password. Single source of truth for the seed path,
# the startup env sync, and the lifespan default-password warning.
DEFAULT_ADMIN_PASSWORD = "change_me_pls"

# Provenance of the stored password (users.password_set_via). Decides whether the
# startup hook may re-apply ADMIN_PASSWORD to a user:
#   env     — written by the first-boot seed or a previous env sync; env governs it.
#   ui      — written through the web UI / HTTP API; startup never touches it.
#   cli     — written by the reset_admin_password CLI; startup never touches it.
#   unknown — pre-existing row backfilled by the migration; classified once at startup.
# ADMIN_PASSWORD_FORCE overrides all of them (see users.sync_admin_password_from_env).
PASSWORD_SET_VIA_ENV = "env"
PASSWORD_SET_VIA_UI = "ui"
PASSWORD_SET_VIA_CLI = "cli"
PASSWORD_SET_VIA_UNKNOWN = "unknown"

MAX_LOGIN_ATTEMPTS = 3
BAN_DURATION_MINUTES = 60  # 1 hour

# Cookie security — Set-Cookie Secure flag.
# Default true (production-safe). MUST be set to false on localhost (HTTP) or browser will silently drop the cookie.


def parse_cookie_secure(raw):
    """The one parsing rule for COOKIE_SECURE, unchanged since v1.3.1.

    Unset means true. Otherwise only a case-insensitive ``true`` enables Secure
    cookies; any other value disables them and never stops startup, so an
    existing install keeps the behaviour it had.
    """
    if raw is None:
        return True
    return raw.strip().lower() == "true"


COOKIE_SECURE = parse_cookie_secure(os.getenv("COOKIE_SECURE"))

# File upload settings
DEFAULT_MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB
DEFAULT_MAX_CLIENT_LOAD = 10000

# Presigned URL TTL settings (seconds).
# SigV4 allows up to 7 days when signing with long-lived IAM access keys.
# STS-backed roles (assume_role / profile) are signed with temporary
# credentials and can expire sooner regardless of the requested TTL — the
# presigned endpoint surfaces a warning for those, it does not hard-clamp.
DEFAULT_PRESIGNED_URL_DEFAULT_TTL = 3600  # 1 hour
DEFAULT_PRESIGNED_URL_MAX_TTL = 604800  # 7 days
PRESIGNED_URL_HARD_CEILING = 604800  # 7 days — absolute SigV4 ceiling
# The 60 s floor (PRESIGNED_URL_MIN_TTL) is a Storage rule: storage/limits.py.
# When a request asks for more than this on an STS-backed role, attach a
# warning that the link may die when the role's session expires.
PRESIGNED_STS_WARNING_THRESHOLD = 3600  # 1 hour

# Text extensions seeded into config.preview_text_extensions for new/legacy
# configs. Controls which TEXT files preview inline in the web UI — admin-editable
# (add / remove / clear). Media (image/video/pdf) always previews regardless.
DEFAULT_PREVIEW_TEXT_EXTENSIONS = ["txt", "md", "json", "yaml", "yml", "log", "csv"]

# Extensions seeded into config.upload_inline_extensions. Files with these
# extensions get Content-Disposition: inline set on the S3 object at upload time,
# so they open in the browser (instead of downloading) when served directly via a
# CDN or presigned URL. svg is intentionally excluded — inline svg from a trusted
# origin is an XSS vector (same rationale as the presigned charset override).
DEFAULT_UPLOAD_INLINE_EXTENSIONS = ["pdf", "png", "jpg", "jpeg", "gif", "webp"]

# S3 settings
S3_USE_SSL = True
S3_VERIFY_SSL = True
