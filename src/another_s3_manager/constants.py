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


def configured_config_file() -> Path:
    """The path the deployment names, whether the file exists or not."""
    return Path(os.getenv("S3_FILE_MANAGER_CONFIG") or LEGACY_CONFIG_FILE)


def legacy_config_in_use() -> bool:
    """True when S3_FILE_MANAGER_CONFIG is set but the legacy file was chosen."""
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    return bool(configured) and CONFIG_FILE == LEGACY_CONFIG_FILE and Path(configured) != LEGACY_CONFIG_FILE


# Application metadata
APP_NAME = "Another S3 Manager"
APP_DESCRIPTION = "Lightweight S3 file management interface"
APP_VERSION = os.environ.get("APP_VERSION", "dev")


def server_address() -> tuple[str, int]:
    """Where the server listens (UVICORN_HOST, PORT)."""
    return os.getenv("UVICORN_HOST", "0.0.0.0"), int(os.getenv("PORT", "8080"))


def local_server_address() -> tuple[str, int]:
    """Where a process in the same container reaches the server: the loopback for "every address"."""
    host, port = server_address()
    return {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host), port


class LocationError(RuntimeError):
    """The data directory is not certain. Nothing was opened or created; the text is for the operator."""


def data_dir_line(directory: str | Path) -> str:
    """The environment line that keeps ASM, also an older release, in this directory."""
    return f"DATA_DIR={os.path.abspath(directory)}"


def _other_data_dir(named: str) -> LocationError:
    return LocationError(
        "The configuration's data_dir differs from the resolved data directory.\n"
        "Set this environment line and restart:\n"
        f"{data_dir_line(named)}"
    )


# The generated session signing key in the data directory (Access owns its content).
JWT_SECRET_FILE_NAME = "jwt_secret"
# The generated configuration key there: protection.DEFAULT_KEY_FILE_NAME, which imports nothing of ASM.
CONFIG_KEY_FILE_NAME = "config.key"

# The directory this process settled on, with the settings it was resolved from.
_resolved_data_dir: tuple[tuple, Path] | None = None


def resolve_data_dir() -> Path:
    """The one answer to where ASM keeps its database, accounts, keys and secrets. Creates nothing.

    `DATA_DIR` wins; otherwise the directory comes from where the configuration file is placed.
    The file itself is read only to notice a `data_dir` that ASM 1.x would have followed: using
    another directory then would start an empty ASM beside the real one, so that raises
    LocationError. An answer holds for the life of the process.
    """
    return _resolve_location()[0]


def require_certain_data_dir() -> None:
    """Raise LocationError rather than start a new database or key in a directory that may be wrong.

    The configuration file can't be read, so it might name another one. Data that is already here
    settles it.
    """
    directory, certain = _resolve_location()
    if not certain and not any((directory / name).exists() for name in (_DB_FILENAME, JWT_SECRET_FILE_NAME)):
        raise LocationError(
            f"The configuration file {CONFIG_FILE} could not be read to find the data directory. "
            "Fix the file, or set DATA_DIR."
        )


def _resolve_location() -> tuple[Path, bool]:
    global _resolved_data_dir
    explicit = os.getenv("DATA_DIR")
    if explicit:
        return Path(explicit), True
    inputs = (os.getenv("S3_FILE_MANAGER_CONFIG"), CONFIG_FILE)
    if _resolved_data_dir is not None and _resolved_data_dir[0] == inputs:
        return _resolved_data_dir[1], True
    directory = _default_data_dir()
    try:
        settings = json.loads(CONFIG_FILE.read_bytes())
    except FileNotFoundError:
        settings = {}
    except (OSError, ValueError, RecursionError):
        return directory, False
    legacy = settings.get("data_dir") if isinstance(settings, dict) else None
    if isinstance(legacy, str) and legacy and os.path.realpath(legacy) != os.path.realpath(directory):
        raise _other_data_dir(legacy)
    _resolved_data_dir = (inputs, directory)
    return directory, True


def get_data_dir() -> Path:
    """`resolve_data_dir`, created if needed."""
    directory = resolve_data_dir()
    if os.getenv("DATA_DIR"):
        directory.mkdir(parents=True, exist_ok=True)
        return directory
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    preferred = Path(configured).parent if configured else directory
    if not _usable_dir(directory):
        logger.error("No writable data directory found; set DATA_DIR to a writable, persistent directory.")
    elif directory != preferred:
        logger.warning(
            "Data directory %s (next to S3_FILE_MANAGER_CONFIG) is not writable; using %s. "
            "Set DATA_DIR to a writable, persistent directory.",
            preferred,
            directory,
        )
    return directory


def _default_data_dir() -> Path:
    # An explicitly placed config file marks the data location: keep the DB next
    # to it. The image sets S3_FILE_MANAGER_CONFIG=/app/data/config.json, so a
    # plain `docker run -v ...:/app/data` persists everything (ASM-67).
    # The *configured* path is used, not the resolved one: with the legacy
    # fallback active CONFIG_FILE sits in the package dir, which the image keeps
    # root-owned. A read-only config dir (ConfigMap) is skipped the same way.
    configured = os.getenv("S3_FILE_MANAGER_CONFIG")
    if not configured:
        return BASE_DIR
    candidates = [Path(configured).parent, IMAGE_DATA_DIR, BASE_DIR]
    for candidate in candidates:
        if _can_use_dir(candidate):
            return candidate
        if (found := _installation_file(candidate)) is not None:
            # Going on to the next one would start an empty ASM beside the real one.
            raise LocationError(
                f"The data directory {candidate} holds an ASM installation ({found}), but ASM cannot write to it. "
                "No other directory was used.\n"
                "Restore write access to that directory, or set DATA_DIR to the directory ASM should use."
            )
    return candidates[0]


def _installation_file(directory: Path) -> str | None:
    """The name of a file only a started ASM leaves there. One that can't be looked up counts as present."""
    for name in (_DB_FILENAME, JWT_SECRET_FILE_NAME, CONFIG_KEY_FILE_NAME):
        try:
            os.lstat(directory / name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            pass
        return name
    return None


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
    """The default SQLite file. Creates nothing."""
    return resolve_data_dir() / _DB_FILENAME


def get_db_path() -> Path:
    """The SQLite DB file path, next to users.json/bans.json; its directory is created if needed."""
    require_certain_data_dir()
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
