"""
Another S3 Manager - Lightweight S3 file management interface
Provides file browsing, upload, and deletion capabilities for S3 buckets
"""

import logging

from another_s3_manager.constants import APP_VERSION
from another_s3_manager.logging_setup import configure_logging, install_access_log_filter

configure_logging()
# The imports below take many seconds under a small CPU limit: say something before them.
logging.getLogger(__name__).info("Another S3 Manager %s is starting.", APP_VERSION)

import base64
import json
import os
import re
import secrets as _secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Annotated, Any, Dict, Literal, NoReturn, Optional
from urllib.parse import parse_qsl

from alembic import command as command  # Preserve the main.command.upgrade patch point.

from another_s3_manager import access as access_service
from another_s3_manager.access import AccessDenied

# Load environment variables from .env file (if it exists)
# This must be done before importing modules that use environment variables
try:
    from dotenv import load_dotenv

    # Load .env file from the same directory as this file
    env_path = Path(__file__).parent / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
    else:
        # Also try to load from current working directory
        load_dotenv()
except ImportError:
    # python-dotenv is optional, continue without it
    pass


from botocore.exceptions import BotoCoreError, ClientError
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field, ValidationError, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, Headers

import another_s3_manager.config as config_module
from another_s3_manager import control_record, move_jobs, schema, storage, web_base
from another_s3_manager import users as users_module
from another_s3_manager.auth import (
    apply_oidc_cookie_operations,
    clear_oauth_request_cookie,
    clear_session_cookie,
    cookies_secure,
    get_current_admin_user,
    get_current_user,
    get_jwt_secret_key,
    has_valid_session,
    hash_password,
    log_cookie_mode,
    map_web_auth_error,
    map_web_oidc_error,
    map_web_token_error,
    oauth_request_cookie,
    oidc_start_error_page,
    oidc_transaction_cookies,
    require_password_current,
    require_same_origin,
    session_cookie,
    set_oauth_request_cookie,
    set_session_cookie,
    verify_csrf_token,
)
from another_s3_manager.config import load_config, resolve_max_file_size, resolve_presigned_ttls
from another_s3_manager.constants import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_VERSION,
    DEFAULT_ADMIN_PASSWORD,
    PASSWORD_SET_VIA_UI,
    PRESIGNED_STS_WARNING_THRESHOLD,
    STATIC_DIR,
    LocationError,
    data_dir_line,
    resolve_data_dir,
    server_address,
)
from another_s3_manager.errors import (
    MoveError,
    PartialDeleteError,
    RoleNotFoundError,
    S3OperationError,
    safe_move_error,
)
from another_s3_manager.metrics import (
    REGISTRY,
    _seed_zero_series,
    auth_bans_active,
    auth_logins_total,
    http_request_duration_seconds,
    http_requests_in_flight,
    http_requests_total,
    mcp_active_tokens,
    roles_gauge,
    upload_rejected_total,
    users_gauge,
)
from another_s3_manager.schema import ensure_schema as _run_alembic_upgrade
from another_s3_manager.storage_service import (
    clear_s3_clients_cache,
    create_folder_for_role,
    delete_object_for_role,
    iter_object_for_role,
    list_buckets_for_role,
    list_objects_client_load_for_role,
    list_objects_for_role,
    list_objects_paginated_for_role,
    role_uses_temporary_credentials,
    upload_fileobj_for_role,
)
from another_s3_manager.storage_service import (
    generate_presigned_url_for_role as s3_generate_presigned_url_for_role,
)
from another_s3_manager.users import (
    count_users,
    get_user_by_username,
    get_users_for_admin,
    load_bans,
    sync_admin_password_from_env,
)
from another_s3_manager.utils import (
    format_boto_error,
    format_content_disposition,
    sanitize_bucket_name,
    validate_password,
)

# Before anything looks for its files: a wrong data directory would start an empty ASM beside the real one.
try:
    resolve_data_dir()
except LocationError as e:
    print(f"ERROR: {e}")
    sys.exit(1)

# Validate required environment variables at startup
try:
    get_jwt_secret_key()
except ValueError as e:
    print(f"ERROR: {e}")
    print("Set the JWT_SECRET_KEY environment variable, or make DATA_DIR writable so ASM can generate one.")
    print("Generate one with: python -c 'import secrets; print(secrets.token_urlsafe(32))'")
    sys.exit(1)

# The session lifetime is validated here once, so an invalid value stops startup with its
# reason instead of turning every later login into a generic 500.
try:
    access_service.validate_lifetime_minutes()
except ValueError as e:
    print(f"ERROR: JWT_ACCESS_TOKEN_EXPIRE_MINUTES={os.environ.get('JWT_ACCESS_TOKEN_EXPIRE_MINUTES')!r}: {e}")
    print("Set it to a whole number of minutes from 1 to 10080, or unset it for the default 180.")
    sys.exit(1)

# Set up logging
logger = logging.getLogger(__name__)


def refuse_invalid_s3manager_env() -> None:
    """Stop with one CRITICAL line per refusal when the s3manager environment can't be honoured.

    Runs at import, before uvicorn starts, so a refusal is a plain exit 1 and never a
    lifespan traceback. Names, booleans and enumerated settings only: never a secret.
    """
    report = config_module.env_bootstrap()
    if report.active and report.errors:
        for line in report.errors:
            logger.critical("s3manager environment: %s", line)
        sys.exit(1)


refuse_invalid_s3manager_env()


def refuse_invalid_base_path() -> str:
    """Stop with one CRITICAL line naming BASE_PATH or ROOT_URL when the base path is invalid.

    Returns the validated base path ("" at the root). Runs at import, like the s3manager
    check above, and again from run_startup_tasks for a changed environment; either way it
    resets the cached value that request handling reads (config.base_path).
    """
    config_module.reset_base_path_cache()
    try:
        return config_module.base_path()
    except ValueError as exc:
        logger.critical("%s", str(exc))  # the text, not the exception: the log filter redacts exceptions
        sys.exit(1)


def _refuse_public_url_outside_base(base: str) -> None:
    """With SSO on, PUBLIC_URL must carry exactly the base path (the IdP redirects back there).

    OIDC_ISSUER and PUBLIC_URL are environment-only, so the stored auth settings do not
    matter here; any other OIDC setting error is reported by the lifespan's oidc_startup.
    """
    if not os.environ.get("OIDC_ISSUER"):
        return
    try:
        settings = access_service.oidc_settings({})
    except ValueError:
        return
    if settings.enabled and settings.public_path != base:
        origin = settings.public_url[: len(settings.public_url) - len(settings.public_path)]
        logger.critical(
            "PUBLIC_URL must be %s%s when ASM is served under %s; register %s%s/api/auth/oidc/callback at the IdP",
            origin,
            base,
            base or "/",
            origin,
            base,
        )
        sys.exit(1)


refuse_invalid_base_path()


from contextlib import asynccontextmanager

from another_s3_manager.mcp_server import mcp as _mcp_instance


def _report_dangling_role_grants() -> None:
    """Report configuration drift without destroying grants on a bad ConfigMap push."""
    try:
        names = {r["name"] for r in load_config().get("roles", []) if r.get("name")}
        missing = {name: count for name, count in users_module.count_grants_by_role().items() if name not in names}
        if missing:
            report = ", ".join(
                f"{name} ({count} {'user' if count == 1 else 'users'})" for name, count in sorted(missing.items())
            )
            logger.warning("Dangling role grants (role no longer in config): %s", report)
    except Exception:
        logger.warning("Dangling role grants report failed; continuing startup", exc_info=True)


def _warn_default_placeholder_yielded() -> None:
    """The first-boot `Default` placeholder now resolves to environment credentials: say whom it reaches."""
    try:
        if not config_module.default_placeholder_yielded():
            return
        holders = users_module.count_grants_by_role().get("Default", 0)
    except Exception:
        logger.warning("Default role yield check failed; continuing startup", exc_info=True)
        return
    logger.warning("role Default now uses credentials from the environment; %d user(s) hold a grant to it", holders)


def _warn_legacy_config_location() -> None:
    """Loudly flag a config still read from the pre-ASM-67 package-dir location."""
    from another_s3_manager import constants

    if constants.legacy_config_in_use():
        logger.warning(
            "config.json was not found at S3_FILE_MANAGER_CONFIG=%s; using the legacy file %s instead. "
            "Move it to %s (or set S3_FILE_MANAGER_CONFIG to where you mount it); the legacy location "
            "is inside the application package and will stop being read in a future release.",
            os.getenv("S3_FILE_MANAGER_CONFIG"),
            constants.LEGACY_CONFIG_FILE,
            os.getenv("S3_FILE_MANAGER_CONFIG"),
        )


def run_startup_tasks() -> None:
    """Everything the app does on startup EXCEPT entering the MCP session manager.

    Synchronous and side-effect-only. Split out of `lifespan` so it can be driven
    directly by tests: `lifespan` can only ever run ONCE per process (FastMCP's
    StreamableHTTPSessionManager.run() is a hard once-per-instance guard, and the
    FastMCP instance is a module-level singleton), which makes multi-boot startup
    scenarios untestable through the lifespan itself. This function has no such
    limit and is idempotent — running it N times is exactly N restarts.
    """
    # 0. Quiet uvicorn access-log noise (health / uptime-monitor / scrape paths).
    #    Installed here, inside startup, so uvicorn has already configured its
    #    `uvicorn.access` logger by the time we attach the filter.
    install_access_log_filter()

    # s3manager-compatible environment (ASM-62): refusals stop startup before anything is
    # served; names, booleans and enumerated settings only are logged, never a secret.
    refuse_invalid_s3manager_env()  # already passed at import; repeated for a changed environment
    compat = config_module.env_bootstrap()
    try:
        config_module.storage_endpoint_policy(compatible=False)
    except ValueError as error:
        logger.critical("%s", str(error))
        raise SystemExit(1) from None

    # Sub-path hosting (ASM-86): an invalid BASE_PATH/ROOT_URL, or PUBLIC_URL outside the
    # base with SSO on, stops startup naming the variable.
    base_path = refuse_invalid_base_path()
    if base_path:
        logger.info("serving under base path %s (from %s)", base_path, config_module.resolve_base_path()[1])
        install_access_log_filter(base_path)  # replaces the step-0 filter: /teamx/health is noise too
    _refuse_public_url_outside_base(base_path)

    # 1. Location, source, key and schema. A source or a key that can't be used is refused before the
    #    schema changes, so the previous release can still start.
    try:
        resolve_data_dir()
        schema.check_startup_database()
        access_service.check_startup_names(role["name"] for role in compat.roles)
    except (LocationError, schema.DatabaseStartupError, config_module.StoredNameInvalid) as error:
        logger.critical("%s", str(error))
        raise SystemExit(1) from None
    first_start = False

    def check_configuration(control: control_record.ControlRecord) -> None:
        nonlocal first_start
        first_start = control.mode == "uninitialized"
        try:
            config_module.check_startup(control)
        except config_module.DocumentError as error:
            _refuse_start(error.reason)

    try:
        _run_alembic_upgrade(preflight=check_configuration)
    except schema.DatabaseStartupError as error:
        logger.critical("%s", str(error))
        raise SystemExit(1) from None
    except Exception:
        logger.critical("alembic upgrade failed", exc_info=True)
        raise
    if config_module.CONFIG_FILE == config_module.LEGACY_CONFIG_FILE:
        _warn_legacy_config_location()
    if compat.active:
        for line in compat.warnings:
            logger.warning("s3manager environment: %s", line)
        logger.info(
            "s3manager environment: %d role(s) from environment: %s",
            len(compat.roles),
            ", ".join(role["name"] for role in compat.roles),
        )

    # 2. The configuration authority: follow the recorded one, or record it and import the 1.x file.
    try:
        config_module.activate(clear_s3_clients_cache)
    except config_module.DocumentError as error:
        _refuse_start(error.reason, first_start)
    except config_module.ConfigInvalid as error:
        _refuse_start(f"The stored configuration can't be used: {error}", first_start)
    try:
        access_service.startup_roles()
    except config_module.StoredNameInvalid as error:
        _refuse_start(str(error), first_start)
    except config_module.ConfigInvalid:
        pass  # Other invalid content keeps answering with the reason until it is fixed.
    _check_and_log_role_settings()

    # 3. Legacy JSON → SQLite migration (idempotent)
    try:
        from another_s3_manager.migration import migrate_json_if_needed

        migrate_json_if_needed()
    except ValueError as error:
        _refuse_start(
            f"Legacy users.json or bans.json cannot be imported: {error}. Fix or delete the file manually, then "
            "restart.",
            first_start,
        )
    except Exception as error:
        # Serving now would offer a seeded default admin instead of the accounts still in the files.
        # The type alone: a database error's text can quote password hashes.
        _refuse_start(
            f"Importing users.json and bans.json failed ({type(error).__name__}). Nothing was imported; fix the "
            "cause, then restart.",
            first_start,
        )

    _report_dangling_role_grants()
    _warn_default_placeholder_yielded()

    # 4. One-time migration: legacy global config.default_role → per-user records
    try:
        _migrate_legacy_default_role()
    except Exception:
        logger.warning("Legacy default_role migration failed; continuing startup", exc_info=True)

    # 5. The configuration and the accounts are both adopted now: rename the imported file.
    try:
        config_module.retire_imported_source()
    except (config_module.ConfigInvalid, config_module.DocumentError) as error:
        logger.warning(
            "The imported configuration file could not be retired; the next start tries again: %s", str(error)
        )

    # 6. Admin password: env sync, then the default-password warning.
    #    The sync runs unconditionally — it is a no-op unless the environment governs the
    #    admin password (users.password_set_via == "env") or the operator explicitly set
    #    ADMIN_PASSWORD_FORCE. It also performs the one-time classification of rows that
    #    predate the provenance column. Placed after steps 1-4 so the password_set_via
    #    column exists and a legacy-JSON-migrated admin row is present before it runs.
    try:
        sync_admin_password_from_env()
    except Exception:
        # Same posture as the migrations above: a failed sync must not brick startup.
        # It touches one row (username == 'admin') and does one bcrypt verify/hash; a
        # transient DB or bcrypt error must not take down every other route. The failure
        # is self-healing — provenance is left as-is and the sync retries on the next boot.
        # (Unlike the alembic step, which IS fatal: a missing column breaks every query.)
        logger.warning("ADMIN_PASSWORD startup sync failed; continuing startup", exc_info=True)

    # s3manager had no sign-in, so a swapped deployment must not open with a public default.
    if compat.active and access_service.admin_password_is_default():
        _refuse_start(_compat_default_admin_refusal(), first_start)

    if os.getenv("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD) == DEFAULT_ADMIN_PASSWORD:
        logger.warning(
            f"ADMIN_PASSWORD is the default '{DEFAULT_ADMIN_PASSWORD}'. CHANGE IT before exposing "
            "this app — admin is exempt from auto-ban and there is no application-level rate limit "
            "on /api/login."
        )


_SCHEMA_IS_UPGRADED = (
    "The database schema is already upgraded, so ASM 1.8 does not start on it. To go back to 1.8, stop ASM"
)
_DOWNGRADE = f"asm db downgrade --to {control_record.DOWNGRADE_TARGETS[0]}"
_WAY_BACK = f"{_SCHEMA_IS_UPGRADED} and run: {_DOWNGRADE} --yes"
# The new file alone would move the data directory to wherever it is.
_WAY_BACK_WITH_CONFIGURATION = (
    f"{_SCHEMA_IS_UPGRADED}, choose a new FILE and run:\n"
    "asm config prepare-rollback --to 1.8 --output FILE --yes\n"
    f"{_DOWNGRADE} --config-file FILE --yes\n"
    "If the first command refuses, fix its reason first. Then start ASM 1.8 with these settings, and with "
    "ASM_ALLOWED_STORAGE_ORIGINS if the first command names it:\n"
    "S3_FILE_MANAGER_CONFIG=FILE\n"
)


def _way_back(first_start: bool) -> str | None:
    """How to return to ASM 1.8, as the database is now. None when that is no longer the question."""
    from another_s3_manager import migration

    try:
        control, upgraded = schema.startup_control()
        if not upgraded or control.origin == control_record.FRESH:
            return None
        if control.mode == "uninitialized":
            return _WAY_BACK
        if first_start or control.retirement_pending or migration.legacy_accounts_wait():
            return _WAY_BACK_WITH_CONFIGURATION + data_dir_line(resolve_data_dir())
    except Exception:
        pass  # The reason is what matters, and a guess could name a command that is refused.
    return None


def _refuse_start(message: str, first_start: bool = False) -> NoReturn:
    """`first_start`: this start found no recorded configuration, so it is the one that adopts it."""
    way_back = _way_back(first_start)
    logger.critical("%s", f"{message}\n{way_back}" if way_back else message)
    raise SystemExit(1) from None


def _check_and_log_role_settings() -> None:
    """What an operator should know about the roles after this start. Refuses nothing."""
    try:
        config = load_config(force_reload=True)
        policy = config_module.storage_endpoint_policy()
    except config_module.ConfigInvalid as error:
        logger.error(
            "The %s can't be used, so ASM answers with errors until it is fixed: %s",
            config_module.authority_name(),
            str(error),
        )
        return
    roles = config.get("roles", [])
    unavailable = getattr(config, "unavailable_roles", {})
    for name, (_, reason) in unavailable.items():
        logger.warning("role '%s' is unavailable: %s", name, reason)
    if policy.strict:
        for line in config_module.refused_endpoints(roles):
            logger.warning("Storage endpoint policy: strict mode. %s", line)
    if not policy.strict and (origins := config_module.storage_endpoint_inventory(roles)):
        logger.warning(
            "Storage endpoint policy: compatible mode. Access to private and loopback addresses was preserved during "
            "the upgrade, not approved: a web admin can point a role at any of them. "
            "Roles use these endpoints: %s. "
            "Check each one. To allow private and loopback destinations only for origins you trust, "
            "list those origins in ASM_ALLOWED_STORAGE_ORIGINS.",
            ", ".join(origins),
        )
        if any(os.getenv(key) for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")):
            logger.warning(
                "HTTP(S)_PROXY is set: ASM cannot check where the proxy connects for role endpoints. "
                "Restrict the proxy's destinations, or set NO_PROXY for the storage hosts."
            )
    for role in roles:
        summary = config_module.role_encryption_summary(role)
        if summary is not None:
            logger.info("role '%s': server-side encryption %s", role.get("name"), summary)
    # Fail closed per role: the instance starts, that role refuses its S3 requests.
    for name, variable in config_module.missing_sse_keys([r for r in roles if r.get("name") not in unavailable]):
        logger.warning(
            "role %s: SSE-C key variable %s is not set; the role refuses its S3 requests until it is set "
            "(exactly 32 bytes) and ASM restarts",
            name,
            variable,
        )


def _compat_default_admin_refusal() -> str:
    """The refusal names the one compose line that fixes it, including when ADMIN_PASSWORD isn't applied."""
    refusal = (
        "s3manager environment: refusing to start while the admin password is the built-in default "
        "(s3manager had no sign-in; ASM does). "
    )
    env_password = os.getenv("ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD
    set_via = access_service.admin_password_set_via()
    if env_password != DEFAULT_ADMIN_PASSWORD and set_via not in (None, "env"):
        # The sync never overrides a password set outside the environment (provenance rule).
        where = {"ui": "in the web UI", "cli": "with the reset CLI"}.get(set_via, "outside the environment")
        return refusal + (
            f"ADMIN_PASSWORD is set but not applied because the admin password was last set {where}. "
            'Add this line under environment: in your compose file once: ADMIN_PASSWORD_FORCE: "1", '
            "restart, then remove it."
        )
    return refusal + 'Add this line under environment: in your compose file: ADMIN_PASSWORD: "<a strong password>"'


# Set by serve() once startup has run before uvicorn; the lifespan then skips it.
_startup_done = False


@asynccontextmanager
async def lifespan(app_: FastAPI):
    """App startup + MCP session manager lifecycle.

    Phase 5 added MCP via FastMCP (SDK 1.12.x). FastMCP's session_manager
    needs an async task group that's only created inside its run() context
    manager — without entering it during startup, every request to /mcp/*
    fails with 'Task group is not initialized.' (We learned the hard way.)

    Migration from on_event('startup') to lifespan also resolves the
    deprecation warning that's been firing since the FastAPI 0.136 bump.

    The startup work itself lives in run_startup_tasks() — see its docstring for
    why it is a separate, directly-callable function.
    """
    if _startup_done:
        install_access_log_filter(config_module.base_path())  # uvicorn configured its access logger after startup ran
    else:
        # Hosts other than serve() (an ASGI server CLI, tests): a refusal propagates as usual.
        run_startup_tasks()
    log_cookie_mode()
    try:
        startup_config = load_config(force_reload=True)
    except config_module.ConfigInvalid:
        # Already logged. The process stays up and answers with the reason; what the environment
        # alone decides about SSO is still checked, so a corrected file needs no restart.
        startup_config = {}
    oidc_settings = access_service.oidc_startup(startup_config)
    oauth_root_paths = access_service.mcp_oauth_root_paths(startup_config)
    if oauth_root_paths:
        logger.info(
            "MCP OAuth is on under a base path: the reverse proxy must route %s and %s from the host root to ASM",
            *oauth_root_paths,
        )
    oidc_task = None
    if oidc_settings.enabled:
        import asyncio

        oidc_task = asyncio.create_task(access_service.discovery_for(oidc_settings).run())

    # Enter FastMCP session manager — REQUIRED for /mcp/* to work.
    try:
        async with _mcp_instance.session_manager.run():
            yield
    finally:
        if oidc_task is not None:
            oidc_task.cancel()
            import asyncio
            from contextlib import suppress

            with suppress(asyncio.CancelledError):
                await oidc_task


app = FastAPI(title=APP_NAME, description=APP_DESCRIPTION, lifespan=lifespan)


@app.middleware("http")
async def oidc_document_policy(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/login" or request.url.path.startswith("/api/auth/oidc/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


# No application-level rate limiting. Brute-force defense lives in the
# username-based ban (auth.record_login_attempt: 3 fails → 1h ban, admins exempt).
# For production deployments expecting public exposure, put the app behind
# Cloudflare Access / WAF (or any reverse proxy with auth) — that is the right
# layer for IP-level rate limiting and DoS protection.
#
# Distinct from rate limiting: SINGLE-REQUEST resource exhaustion (one
# unauthenticated request streaming an unbounded body into RAM or the temp dir)
# is handled in-app by the body limits below (the three dedicated guards plus
# _RequestBodyLimit for every other route), because no reverse-proxy body cap
# is guaranteed to exist on a bare `docker compose` deployment.


# resolve_max_file_size() itself now lives in config.py (imported above) — it
# used to be hand-copied in mcp_server.py too, and the two could silently
# drift apart. Both main.py's guard/route and mcp_server.py's upload_file
# tool now call the single config.py implementation.


# Fixed headroom (bytes) added on top of the base64 inflation below, for the
# JSON-RPC envelope wrapped around content_base64: `{"jsonrpc":"2.0","id":...,
# "method":"tools/call","params":{"name":"upload_file","arguments":{"role":
# ...,"bucket":...,"path":...,"content_base64":"..."}}}` plus whatever
# role/bucket/path strings the caller passes. Generous on purpose — role,
# bucket, and path names are short in practice, and the cost of this headroom
# is a few KB of RAM per request, not per byte of upload.
MCP_JSON_ENVELOPE_OVERHEAD_BYTES = 8192


def resolve_mcp_body_max_bytes() -> int:
    """Bound the /mcp request body size so a legitimate upload_file call fits.

    upload_file carries the file's bytes as base64 in `content_base64` — 4/3
    of the raw byte count (rounded up to a multiple of 4 for padding) — inside
    a JSON-RPC envelope. A body cap set equal to max_file_size would reject
    uploads that are well WITHIN the operator's configured limit, because the
    wire body is always larger than the decoded payload it carries.

    DO NOT simplify this to `return resolve_max_file_size()` — that would
    silently break every upload_file call whose file is bigger than ~75% of
    max_file_size (the base64 overhead alone already exceeds a same-sized cap;
    see the module's upload-guard tests for the regression this closes).

    Every other MCP tool call (list_roles, list_buckets, delete_file, ...) is
    small — role/bucket/path strings, no binary payload — and never
    approaches this bound regardless of how generous it is.
    """
    max_file_size = resolve_max_file_size()
    # ceil(n / 3) * 4 — exact base64-with-padding length for n raw bytes.
    base64_len = ((max_file_size + 2) // 3) * 4
    return base64_len + MCP_JSON_ENVELOPE_OVERHEAD_BYTES


# Body limits, one table. Every request body is bounded before any route parses it:
# the three dedicated guards below own their routes (upload: Content-Length against
# max_file_size; /mcp POST: Content-Length against resolve_mcp_body_max_bytes(); move,
# folder and cleanup: 256 KiB counted on the wire), and _RequestBodyLimit caps every
# other route at REQUEST_BODY_MAX_BYTES. The largest legitimate body there is a
# POST /api/config with the full role list, far below 1 MiB.
REQUEST_BODY_MAX_BYTES = 1024 * 1024
MOVE_BODY_MAX_BYTES = 256 * 1024
_MOVE_BODY_ROUTE = re.compile(r"/api/buckets/[^/]+/(folders|move(?:/preflight)?)")
_MOVE_CLEANUP_ROUTE = re.compile(r"/api/jobs/[^/]+/cleanup")


def _is_upload_route(method: str, path: str) -> bool:
    return method == "POST" and path.startswith("/api/buckets/") and path.endswith("/upload")


def _is_mcp_post(method: str, path: str) -> bool:
    return method == "POST" and (path == "/mcp" or path.startswith("/mcp/"))


def _move_body_template(method: str, path: str) -> Optional[str]:
    """The bounded metric template of a move-guarded route, or None for any other request."""
    if method != "POST":
        return None
    bucket_match = _MOVE_BODY_ROUTE.fullmatch(path)
    if bucket_match:
        return "/api/buckets/{bucket_name}/" + bucket_match[1]
    if _MOVE_CLEANUP_ROUTE.fullmatch(path):
        return "/api/jobs/{job_id}/cleanup"
    return None


def _has_dedicated_body_guard(method: str, path: str) -> bool:
    return _is_upload_route(method, path) or _is_mcp_post(method, path) or _move_body_template(method, path) is not None


# Upload body-guard — MUST stay registered BEFORE _http_metrics in module
# order. Starlette's add_middleware() prepends, so the LAST-registered
# middleware is outermost; registering the guard first keeps _http_metrics
# wrapped AROUND it, and a guard-rejected request (401/411/413) is still
# counted in as3m_http_requests_total. Routing never runs for guard-rejected
# requests, so _http_metrics labels them by the guard-stamped template below
# (see _metric_path_template).
@app.middleware("http")
async def _upload_body_guard(request: Request, call_next):
    """Reject unauth / length-less / oversize uploads BEFORE the body is read.

    FastAPI parses the multipart body — Starlette spools each part to a
    SpooledTemporaryFile (disk above 1 MB) — to satisfy the route's
    `File(...)` parameter BEFORE dependencies like get_current_user run.
    Without this guard, an unauthenticated multi-GB POST fills the temp dir
    and only then receives its 401. Returning here without calling call_next
    means the request body is never read from the socket.

    The auth-gate below uses has_valid_session (a cheap, DB-free JWT decode),
    NOT get_current_user, because this is a bare synchronous call inside an
    `async def` middleware: get_current_user runs get_user_by_username() (a
    blocking SQLAlchemy query) and calling it here would block the event loop thread
    on every upload request. The authoritative, DB-backed check still runs
    in the handler via Depends(get_current_user) — this guard only rejects
    the cheap, unauthenticated case before the body is read.

    CSRF is deliberately NOT checked here: a CSRF failure requires an
    already-valid session (not an unauthenticated-DoS vector), and such a
    client's body is already bounded by the Content-Length check below.
    """
    if _is_upload_route(request.method, request.url.path):
        # Stamp the route's path template into scope so _http_metrics labels a
        # guard-rejected request (routing never runs for it) by the upload route
        # rather than the generic "<unmatched>" fallback. Set once, before any of
        # the three reject responses below, so all of them benefit. Must match
        # the route decorator's path exactly: @app.post("/api/buckets/{bucket_name}/upload").
        # Generic key name (`guard_path_template`, not `upload_*`) because
        # _mcp_body_guard below stamps the same key for the same reason.
        request.scope["guard_path_template"] = "/api/buckets/{bucket_name}/upload"

        # 1. Auth-gate. has_valid_session is a pure JWT decode (no DB query),
        #    so it's safe to call synchronously off the event loop. It cannot
        #    raise HTTPException, so this returns the response directly
        #    rather than the try/except HTTPException pattern used elsewhere.
        if not has_valid_session(request):
            return JSONResponse(status_code=401, content={"detail": "Not authenticated"})

        # 2. Strict Content-Length requirement (411) — closes the
        #    chunked-transfer bypass. Browsers' XHR/fetch and `curl -T`
        #    always send Content-Length. Malformed values count as missing.
        #    Deliberately NOT counted in upload_rejected_total: protocol
        #    error, not a business reject (spec decision 2026-07-11).
        content_length = request.headers.get("content-length")
        try:
            declared_size = int(content_length) if content_length is not None else None
        except ValueError:
            declared_size = None
        # A negative declared size is nonsensical and must not fall through:
        # int("-5") is neither None (no 411 above) nor > max_file_size (no 413
        # below), so without this check it would reach call_next and the body
        # would be spooled before the handler's own true-size check runs.
        # Upstream uvicorn/h11 usually reject this at the framing layer, but
        # the guard's own logic shouldn't rely on that.
        if declared_size is None or declared_size < 0:
            return JSONResponse(
                status_code=411,
                content={"detail": "Content-Length header is required for uploads"},
            )

        # 3. Bound the declared size (413). The handler re-checks the true
        #    spooled size as defense-in-depth against under-reported values.
        max_file_size = await run_in_threadpool(resolve_max_file_size)
        try:
            storage.check_upload_size(declared_size, max_file_size)
        except storage.UploadTooLarge:
            upload_rejected_total.labels(reason="size_limit").inc()
            size_mb = max_file_size / (1024 * 1024)
            return JSONResponse(
                status_code=413,
                content={"detail": f"File size exceeds maximum allowed size of {size_mb}MB"},
            )
    return await call_next(request)


# MCP body-guard — MUST stay registered BEFORE _http_metrics in module order,
# same reasoning as _upload_body_guard above: the LAST-registered middleware
# is outermost, so registering this one first keeps _http_metrics wrapped
# AROUND it and a guard-rejected /mcp request is still counted in
# as3m_http_requests_total.
@app.middleware("http")
async def _mcp_body_guard(request: Request, call_next):
    """Reject oversize /mcp request bodies BEFORE they are read off the socket.

    By the time an MCP tool body runs (including upload_file's own
    FILE_TOO_LARGE check — see mcp_server.py), the JSON-RPC request has
    already been fully read and parsed into a Python str/dict by FastMCP's
    Streamable HTTP transport. A tool-level check cannot prevent that RAM
    from being spent; only a transport-level body bound can. This mirrors
    _upload_body_guard's posture for the web upload route: require
    Content-Length (closes the chunked-transfer bypass — a body with no
    declared size can't be size-checked before reading it) and 413 above a
    ceiling derived from max_file_size (see resolve_mcp_body_max_bytes) before
    call_next ever runs.

    No auth-gate here, unlike _upload_body_guard: the web guard can cheaply
    pre-check the session cookie with has_valid_session (a pure JWT decode).
    MCP auth is a Bearer token validated per-tool-call inside the tool body
    (authenticate_mcp_request, which does a DB lookup) — there is no
    equivalent cheap pre-body check to hoist in front of the read, and this
    guard's job is narrower anyway: bound the body size regardless of who is
    asking, not decide who is allowed to ask.

    The `request.method == "POST"` scoping below is LOAD-BEARING, not an
    incidental narrowing: the MCP streamable-HTTP transport's SSE event
    stream (and its resumption stream) is a GET, and session teardown is a
    DELETE. Only the SDK's single POST verb ever carries a JSON-RPC body, and
    that POST always sets Content-Length (verified independently during
    review — see tests/test_mcp_upload_guard.py's GET-exemption test for the
    same reasoning spelled out from the test side). If this guard is ever
    changed to apply to GET, a 411 on the SSE stream breaks EVERY MCP
    session, for every agent — do not widen this beyond POST.
    """
    if _is_mcp_post(request.method, request.url.path):
        # Stamp the path template into scope, same scope key as
        # _upload_body_guard above (_metric_path_template would also map any
        # /mcp path to "/mcp"; the stamp keeps the label explicit).
        request.scope["guard_path_template"] = "/mcp"

        content_length = request.headers.get("content-length")
        try:
            declared_size = int(content_length) if content_length is not None else None
        except ValueError:
            declared_size = None
        # Same reasoning as _upload_body_guard: int("-5") is neither None nor
        # > the ceiling, so a negative declared size must be rejected explicitly
        # rather than relying on the framing layer to have already caught it.
        if declared_size is None or declared_size < 0:
            return JSONResponse(
                status_code=411,
                content={"detail": "Content-Length header is required for /mcp requests"},
            )

        max_body_bytes = await run_in_threadpool(resolve_mcp_body_max_bytes)
        if declared_size > max_body_bytes:
            # Same counter/reason the web upload guard uses — both are
            # "an upload was refused before reaching S3", just via different
            # transports.
            upload_rejected_total.labels(reason="size_limit").inc()
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request body exceeds maximum allowed size of {max_body_bytes} bytes"},
            )
    return await call_next(request)


# Exception handler to ensure all errors return JSON
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.exception_handler(config_module.ConfigInvalid)
@app.exception_handler(access_service.ConfigurationChanged)
async def config_invalid_handler(
    request: Request, exc: config_module.ConfigInvalid | access_service.ConfigurationChanged
):
    # An unusable configuration is never applied; requests that read it are refused until it is fixed.
    return JSONResponse(status_code=503, content={"detail": exc.public_detail()})


_CONFIG_ERROR_STATUS = {
    "CONFIG_INVALID_JSON": 400,
    "CONFIG_PRECONDITION_INVALID": 400,
    "CONFIG_CONFLICT": 412,
    "CONFIG_TOO_LARGE": 413,
    "CONFIG_MANAGED": 403,
    "CONFIG_INTERPOLATION_FORBIDDEN": 422,
    "CONFIG_VERSION_UNSUPPORTED": 422,
    "CONFIG_VERSION_REQUIRED": 422,
    "CONFIG_OPERATOR_ONLY": 422,
    "CONFIG_RUNTIME_FIELD": 422,
    "CONFIG_KEY_UNAVAILABLE": 503,
    "CONFIG_INVALID": 503,
    "CONFIG_SAVE_FAILED": 500,
}


@app.exception_handler(config_module.DocumentError)
async def config_document_handler(request: Request, exc: config_module.DocumentError):
    """A refused configuration document or save: its stable code and the fixed text for it."""
    detail = {"code": exc.code, "message": exc.public_message()}
    if isinstance(exc, config_module.ConfigConflict):
        detail["current_generation"] = str(exc.current_generation)
    logger.info("Configuration request refused code=%s reason=%s", exc.code, exc.reason)
    return JSONResponse(status_code=_CONFIG_ERROR_STATUS.get(exc.code, 500), content={"detail": detail})


@app.exception_handler(RequestValidationError)
async def request_validation_handler(request: Request, exc: RequestValidationError):
    if request.method == "POST" and request.url.path == "/api/config":
        # The only thing FastAPI checks on this route is that the body is a JSON object.
        return await config_document_handler(
            request, config_module.DocumentError("CONFIG_INVALID_JSON", "the body is not a JSON object")
        )
    return await request_validation_exception_handler(request, exc)


class _MoveBodyGuard:
    """Bound actual ASGI body bytes before JSON decoding, including chunked bodies."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        template = _move_body_template(scope["method"], scope["path"])
        if template is None:
            return await self.app(scope, receive, send)
        scope["guard_path_template"] = template
        if not has_valid_session(Request(scope)):
            return await JSONResponse({"detail": "Not authenticated"}, status_code=401)(scope, receive, send)
        body = await _read_bounded_body(receive, MOVE_BODY_MAX_BYTES)
        if body is _BODY_DISCONNECTED:
            return
        if body is _BODY_TOO_LARGE:
            return await JSONResponse({"detail": MoveError("BODY_TOO_LARGE", 413).detail()}, status_code=413)(
                scope, receive, send
            )
        await self.app(scope, _replay_body(body, receive), send)


_BODY_TOO_LARGE = object()
_BODY_DISCONNECTED = object()


async def _read_bounded_body(receive, limit: int):
    """Read the whole ASGI body, counting real bytes (chunked included); stop above limit.

    Returns the body, _BODY_TOO_LARGE as soon as more than `limit` bytes arrived (the
    rest is never read), or _BODY_DISCONNECTED if the client went away.
    """
    chunks = []
    length = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return _BODY_DISCONNECTED
        chunk = message.get("body", b"")
        length += len(chunk)
        if length > limit:
            return _BODY_TOO_LARGE
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


def _replay_body(body: bytes, receive):
    """An ASGI receive that delivers the buffered body once, then the original stream (disconnects)."""
    delivered = False

    async def replay():
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


class _RequestBodyLimit:
    """Cap every request body that no dedicated guard owns, before any route parses it (C-02).

    FastAPI reads and parses JSON and form bodies before route dependencies such as
    get_current_user or verify_csrf_token run, so without this an anonymous client could
    push an unbounded body into RAM (JSON, urlencoded) or the temp dir (multipart) on
    any body route, login included. A declared Content-Length above the cap is refused
    without reading a byte; otherwise the real bytes are counted, chunked bodies
    included, and the request is refused as soon as the count passes the cap. Requests
    without Content-Length and Transfer-Encoding carry no body and pass untouched, so
    GET streams (the MCP SSE stream) keep their original receive.
    """

    def __init__(self, app, max_bytes: int = REQUEST_BODY_MAX_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    def _too_large(self, scope):
        if scope["method"] == "POST" and scope["path"] == "/api/config":
            error = config_module.DocumentError("CONFIG_TOO_LARGE", "the request body is too large")
            return JSONResponse(
                status_code=413, content={"detail": {"code": error.code, "message": error.public_message()}}
            )
        return JSONResponse(
            status_code=413,
            content={"detail": f"Request body exceeds maximum allowed size of {self.max_bytes} bytes"},
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or _has_dedicated_body_guard(scope["method"], scope["path"]):
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        content_length = headers.get("content-length")
        if content_length is None and "transfer-encoding" not in headers:
            return await self.app(scope, receive, send)
        try:
            declared_size = int(content_length) if content_length is not None else 0
        except ValueError:
            declared_size = 0
        if declared_size > self.max_bytes:
            return await self._too_large(scope)(scope, receive, send)
        body = await _read_bounded_body(receive, self.max_bytes)
        if body is _BODY_DISCONNECTED:
            return
        if body is _BODY_TOO_LARGE:
            return await self._too_large(scope)(scope, receive, send)
        await self.app(scope, _replay_body(body, receive), send)


app.add_middleware(_MoveBodyGuard)
# Registered after _MoveBodyGuard and before _http_metrics, so a 413 from it is counted.
app.add_middleware(_RequestBodyLimit)


UNMATCHED_PATH_TEMPLATE = "<unmatched>"


def _metric_path_template(request: Request) -> str:
    """The bounded path_template label: never the concrete, client-controlled path (C-05).

    Routed requests use the route pattern. When routing never set a route (a request a
    guard refused before call_next, anything under the /mcp mount, which sets no route,
    or the MCP kill switch), a guard-stamped template wins, then everything under /mcp
    is "/mcp" and anything else is "<unmatched>". An anonymous client varying the URL
    therefore can't mint new label series.
    """
    route = request.scope.get("route")
    if route is not None:
        return route.path
    stamped = request.scope.get("guard_path_template")
    if stamped:
        return stamped
    path = request.url.path
    if path == "/mcp" or path.startswith("/mcp/"):
        return "/mcp"
    return UNMATCHED_PATH_TEMPLATE


# HTTP metrics middleware - registered late so it sees the final response status
# (after exception handlers have run and converted exceptions to proper HTTP responses).
@app.middleware("http")
async def _http_metrics(request: Request, call_next):
    start = time.perf_counter()
    http_requests_in_flight.inc()
    try:
        response = await call_next(request)
    finally:
        # Decrement even if call_next raised, so an unhandled exception
        # never leaks the gauge upward.
        http_requests_in_flight.dec()
    duration = time.perf_counter() - start
    path_template = _metric_path_template(request)
    method = request.method
    status_code = str(response.status_code)
    http_requests_total.labels(method=method, path_template=path_template, status_code=status_code).inc()
    http_request_duration_seconds.labels(method=method, path_template=path_template).observe(duration)
    return response


# Canonical bare /mcp — registered BEFORE the kill-switch below, so Starlette's
# add_middleware() prepend order leaves the kill-switch OUTSIDE this one and it
# still evaluates the original, un-rewritten path (it matches both forms itself).
@app.middleware("http")
async def _mcp_canonical_path(request: Request, call_next):
    """Serve a bare /mcp directly instead of 307-redirecting it to /mcp/.

    Starlette's Mount matches with a regex equivalent to ^/mcp(?P<path>/.*)$,
    so a request to exactly /mcp never matches the mount; the router then falls
    through to redirect_slashes and answers 307 -> /mcp/. MCP clients that do
    not follow redirects cannot connect at all — and a bare /mcp is both how
    every other MCP server is addressed and what our own MCP_SERVER_INSTRUCTIONS
    text tells agents to use. Rewriting the path before routing makes the mount
    match directly, so both forms answer 200.

    Exact match only: /mcpfoo must still 404, so never use startswith("/mcp").
    """
    if request.scope["path"] == "/mcp":
        request.scope["path"] = "/mcp/"
        request.scope["raw_path"] = b"/mcp/"
    return await call_next(request)


# MCP kill-switch middleware — must be registered BEFORE the MCP sub-app is
# mounted so Starlette evaluates it on every /mcp/* request.
@app.middleware("http")
async def _mcp_kill_switch(request: Request, call_next):
    """Return 503 for all /mcp paths when mcp_enabled=False in config.

    Match both /mcp (without trailing slash — Starlette would 307-redirect
    this to /mcp/ unless we intercept first) and /mcp/* so the kill-switch
    can't be bypassed via the no-slash form.
    """
    path = request.url.path
    if path == "/mcp" or path.startswith("/mcp/"):
        cfg = await run_in_threadpool(config_module.load_config, force_reload=False)
        if not cfg.get("mcp_enabled", True):
            return JSONResponse(
                {"error": "MCP_DISABLED", "message": "MCP API is disabled"},
                status_code=503,
            )
    return await call_next(request)


# Registered LAST, so it is the outermost middleware. Route exceptions reach
# config_invalid_handler, but an invalid config read by a middleware (upload/MCP
# body guards, the MCP kill-switch, which also covers every /mcp request before
# its bearer auth) would otherwise escape to the generic 500. Same 503 and reason.
@app.middleware("http")
async def _config_invalid_guard(request: Request, call_next):
    try:
        return await call_next(request)
    except (config_module.ConfigInvalid, access_service.ConfigurationChanged) as exc:
        return await config_invalid_handler(request, exc)


# The one home of anti-framing (S11): every text/html response, whatever produced
# it (SPA, OIDC callback page, /docs, /redoc, error pages), refuses to be framed.
# Registered after _config_invalid_guard, so it is outside it and sees its answers too.
@app.middleware("http")
async def _anti_framing(request: Request, call_next):
    response = await call_next(request)
    if response.headers.get("content-type", "").startswith("text/html"):
        policy = response.headers.get("content-security-policy")
        if policy is None:
            response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        elif "frame-ancestors" not in policy:
            response.headers["Content-Security-Policy"] = f"{policy}; frame-ancestors 'none'"
        response.headers.setdefault("X-Frame-Options", "DENY")
    return response


class _ConfigurationOperation:
    """One HTTP request is one configuration operation, its guards and middlewares included.

    Plain ASGI: every task the middlewares above start for the request inherits the operation.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        with config_module.operation():
            await self.app(scope, receive, send)


# After every @app.middleware, so it is outside them all; only BasePathMiddleware is further out.
app.add_middleware(_ConfigurationOperation)


def _check_metrics_auth(request: Request) -> None:
    """Enforce optional basic auth on /metrics. Open when METRICS_PASSWORD is unset."""
    expected = os.getenv("METRICS_PASSWORD")
    if not expected:
        return  # endpoint is open
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        raise HTTPException(
            status_code=401,
            detail="Basic auth required",
            headers={"WWW-Authenticate": 'Basic realm="metrics"'},
        )
    try:
        decoded = base64.b64decode(auth[6:]).decode()
        username, password = decoded.split(":", 1)
    except Exception:
        raise HTTPException(status_code=401, detail="Malformed basic auth")
    if username != "metrics" or not _secrets.compare_digest(password, expected):
        raise HTTPException(status_code=401, detail="Invalid credentials")


# Scrape-time callbacks. Computing at scrape time (rather than hooking every
# mutation) means the gauge can never drift out of sync with its source of truth
# (the database, or the configuration for roles_gauge).
auth_bans_active.set_function(lambda: float(len(load_bans())))
mcp_active_tokens.set_function(lambda: float(access_service.count_active_tokens()))
users_gauge.set_function(lambda: float(count_users()))
roles_gauge.set_function(lambda: float(len(load_config(force_reload=False).get("roles", []))))

# Pre-create fixed-enum counter series at 0 so the very first real increment
# is visible to Grafana's increase()/rate() panels (see metrics.py's
# _seed_zero_series docstring). Module-level, like the callbacks above, so it
# runs exactly once per process at import time -- doesn't depend on the ASGI
# server actually entering the `lifespan` async context manager.
_seed_zero_series()


@app.get("/metrics")
def metrics_endpoint(request: Request):
    """Prometheus metrics exposition endpoint. Optional METRICS_PASSWORD basic auth."""
    _check_metrics_auth(request)
    return Response(content=generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)


# Health endpoint (no auth required). It stays on the event loop: it must answer while every worker
# thread waits for the database.
@app.get("/health")
async def health():
    return {"status": "ok", "version": APP_VERSION}


def _migrate_legacy_default_role() -> None:
    """Copy the legacy global `config.default_role` into compatible user records.

    Runs at startup. Idempotent. Only updates users whose `default_role IS NULL`
    AND who have the legacy role in their `allowed_roles`. Skips silently if
    config has no legacy default. After this migration, `config.default_role`
    is silently ignored on read (the imported or managed settings may still carry
    it — that's fine, harmless legacy data).
    """
    from another_s3_manager import users  # avoid circular imports

    updated_count = 0

    def migrate():
        nonlocal updated_count
        config = load_config()
        legacy_default = config.get("default_role")
        if legacy_default:
            for user in users.load_users().get("users", []):
                if user.get("default_role") is None and legacy_default in user.get("allowed_roles", []):
                    users.update_user(user["username"], default_role=legacy_default, config=config)
                    updated_count += 1
        return legacy_default

    legacy_default = access_service.retry_on_configuration_change(migrate)
    if updated_count > 0:
        logger.info(
            "Migrated legacy config.default_role='%s' to %d user records",
            legacy_default,
            updated_count,
        )


def _enforce_password_policy(password: str, config: dict | None = None) -> None:
    """Reject the request if the password fails the configured policy.

    Raises HTTPException(422) with a structured detail so the frontend can
    render per-requirement checkmarks. Loads the policy from the cached
    config (no file IO unless the cache is cold), or from the `config` the password is
    written under.
    """
    if config is None:
        config = config_module.load_config(force_reload=False)
    failures = validate_password(password, config)
    if failures:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "Password does not meet policy", "failed_requirements": failures},
        )


# ============================================================================
# Routes
#
# Nothing on the event loop may read the configuration or an account: both can wait for the
# database. A route is a plain `def`, which FastAPI runs in a worker thread, unless it awaits
# something; what an `async def` reads goes through run_in_threadpool.
# ============================================================================


_OIDC_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
# SPA documents that carry no-store and no-referrer (anti-framing is _anti_framing's, for all HTML).
_PRIVATE_SPA_DOCUMENTS = frozenset({"login", "oauth/consent", "oauth/error"})


@app.get("/api/auth/oidc/login")
def oidc_login(request: Request, return_to: str = "/"):
    result = access_service.start_oidc_login(return_to, oidc_transaction_cookies(request))
    error_page = oidc_start_error_page(result.code, request.headers.get("accept"))
    if error_page:
        response = RedirectResponse(error_page, status_code=302, headers=_OIDC_HEADERS)
    elif result.code:
        response = JSONResponse(
            {"detail": {"code": result.code}},
            status_code=map_web_oidc_error("start", result.code),
            headers=_OIDC_HEADERS,
        )
    else:
        response = RedirectResponse(result.redirect, status_code=302, headers=_OIDC_HEADERS)
    apply_oidc_cookie_operations(response, result.cookies)
    return response


@app.get("/api/auth/oidc/callback")
async def oidc_callback(request: Request):
    result = await access_service.complete_oidc_login(request.query_params, oidc_transaction_cookies(request))
    status_code = map_web_oidc_error("callback", result.code)
    if status_code is not None:
        response = JSONResponse({"detail": {"code": result.code}}, status_code=status_code, headers=_OIDC_HEADERS)
    elif result.session:
        from html import escape

        # HTML, not a Location header: BasePathMiddleware does not see it, so add the base here.
        target = escape(web_base.external_path(result.redirect, config_module.base_path()), quote=True)
        response = HTMLResponse(
            '<!doctype html><meta http-equiv="refresh" content="0;url='
            + target
            + '"><a href="'
            + target
            + '">Continue</a>',
            # _anti_framing adds frame-ancestors and X-Frame-Options.
            headers={**_OIDC_HEADERS, "Content-Security-Policy": "default-src 'none'"},
        )
        set_session_cookie(response, result.session, result.lifetime_minutes * 60)
    else:
        response = RedirectResponse(result.redirect, status_code=302, headers=_OIDC_HEADERS)
    apply_oidc_cookie_operations(response, result.cookies)
    return response


@app.post("/api/login")
def login(
    request: Request,
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    _same_origin: None = Depends(require_same_origin),
):
    """Login endpoint — issues an httpOnly cookie carrying the JWT."""
    try:
        try:
            principal = access_service.authenticate_local(username, password, load_config())
        except access_service.AuthenticationError as error:
            status_code, detail, reason = map_web_auth_error("login", error)
            auth_logins_total.labels(method="local", result=reason).inc()
            raise HTTPException(status_code=status_code, detail=detail) from None
        user = principal.to_user_dict()
        auth_logins_total.labels(method="local", result="success").inc()

        # Generate CSRF token and embed in the signed JWT (defence-in-depth).
        # The JWT itself is delivered as an httpOnly cookie so JS cannot read it;
        # the CSRF token is exposed via /api/me for the client to echo back in
        # the X-CSRF-Token header on mutating requests.
        lifetime = access_service.validate_lifetime_minutes()
        access_token = access_service.issue_session(principal, method="pwd", lifetime_minutes=lifetime)

        set_session_cookie(response, access_token, lifetime * 60)

        return {"user": {"username": username, "is_admin": user.get("is_admin", False)}}
    except (HTTPException, config_module.ConfigInvalid, access_service.ConfigurationChanged):
        raise
    except Exception:
        # Log the full exception server-side; never echo str(e) back to the client
        # (SQLAlchemy errors include SQL text + table names, requests / boto / etc
        # may include URLs, credentials, or internal paths).
        logger.exception("Login failed unexpectedly for username=%s", username)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login failed",
        )


@app.post("/api/logout")
def logout(response: Response, _same_origin: None = Depends(require_same_origin)):
    """Clear the auth cookie. No session required, but only from ASM's own pages (no logout CSRF)."""
    clear_session_cookie(response)
    return {"ok": True}


@app.get("/api/me")
def get_current_user_info(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Get current user information"""
    is_admin = current_user.get("is_admin", False)
    config = load_config()
    # Admins can access every role in the config — surface the full list so the
    # React sidebar matches admin permissions without an extra /api/config call.
    allowed_roles = access_service.allowed_roles(current_user, config)
    # disable_deletion: env var OR config (env wins). Mirrors the same combined
    # check used in /api/config so the two endpoints don't disagree.
    disable_deletion = config_module.is_deletion_disabled(config)
    # Computed default_role: explicit choice if still valid, else first of
    # allowed_roles, else null. Helper lives in users.py so the rule lives
    # next to the data layer that stores explicit_default.
    from another_s3_manager.users import compute_default_role

    default_role = compute_default_role(current_user.get("default_role"), allowed_roles)
    # max_file_size: surface to client so it can validate sizes BEFORE the
    # multipart POST and show a useful error per file. Without this, the
    # browser uploads up to the limit, the backend rejects with 400, and the
    # user sees a generic toast that doesn't say "this file is N MB, limit is M".
    max_file_size = resolve_max_file_size(config)
    return {
        "username": current_user.get("username"),
        "is_admin": is_admin,
        "auth_source": current_user.get("auth_source", "local"),
        "managed_by_sso": access_service.managed_by_sso(current_user),
        **({"session_identity": current_user["session_identity"]} if current_user.get("session_identity") else {}),
        "csrf_token": current_user.get("csrf_token"),  # Return CSRF token for client
        "theme": current_user.get("theme", "auto"),  # Return user's theme preference
        "allowed_roles": allowed_roles,
        "role_permissions": {
            role: {
                "delete": access_service.deletion_allowed(config, role),
                "presign": _role_presign_allowed(config, role),
            }
            for role in allowed_roles
        },
        "default_role": default_role,
        "must_change_password": bool(current_user.get("must_change_password", False)),
        # The change-password page reads the policy here: a session that must change its
        # password may not read /api/config.
        "password_policy": {key: config.get(key, 0) for key in _PASSWORD_POLICY_KEYS},
        "disable_deletion": disable_deletion,
        "max_file_size": max_file_size,
        # The consent page and the MCP tokens page explain MCP state from here (1.8.0).
        "mcp": access_service.mcp_access_summary(current_user, config),
        # How this session signed in ("pwd" or "oidc"): "Confirm it's you" repeats it, so an
        # admin's password sign-in works while SSO is down.
        "session_amr": current_user.get("amr"),
        "app_name": APP_NAME,  # Return app name for client
        "app_version": APP_VERSION,
    }


_PASSWORD_POLICY_KEYS = (
    "password_min_length",
    "password_min_uppercase",
    "password_min_lowercase",
    "password_min_digits",
    "password_min_special",
)


def _role_presign_allowed(config: Dict[str, Any], role: str) -> bool:
    """Whether the role can sign temporary links (false for SSE-C)."""
    try:
        config_module.require_role_presign_allowed(role, config)
    except storage.PresignUnavailable:
        return False
    return True


@app.get("/api/app-info")
def get_app_info():
    """Get application information (public endpoint)"""
    return {
        "auth": access_service.oidc_runtime(load_config(), public=True),
        # Lets the sign-in page explain a dropped Secure cookie on plain HTTP.
        "cookie_secure": cookies_secure(),
        "app_name": APP_NAME,
        "app_description": APP_DESCRIPTION,
        "app_version": APP_VERSION,
    }


_NO_STORE = {"Cache-Control": "no-store"}


@app.get("/api/admin/users")
def list_users(current_user: Dict[str, Any] = Depends(get_current_admin_user)):
    """List all users (admin only)"""
    # Always reload config to get latest roles
    config = load_config(force_reload=True)
    available_roles = [role.get("name") for role in config.get("roles", [])]
    # Returns user list including id field (used by admin token creation)
    user_list = get_users_for_admin()
    sso_links = access_service.sso_links_for_admin(config)
    names = set(available_roles)
    for user in user_list:
        user["managed_by_sso"] = access_service.managed_by_sso(user)
        user.pop("mapping_mode_applied", None)
        stored = user["allowed_roles"]
        user["allowed_roles"] = users_module.effective_allowed_roles(stored, names)
        user["missing_roles"] = [name for name in stored if name not in names]
        user.update(sso_links.get(user["id"], {"sso_link": {"state": "none"}, "sso_waiting_first_login": False}))
    return JSONResponse({"users": user_list, "available_roles": available_roles}, headers=_NO_STORE)


# ---------------------------------------------------------------------------
# SSO account linking (ASM-91). Thin adapters: read the raw JSON body (no Pydantic model,
# so no validation error can echo input), call Access and map AccessDenied.code.
# ---------------------------------------------------------------------------

_INVALID_JSON = {"code": "INVALID_JSON", "message": "The request body must be a JSON object."}


async def _sso_link_body(request: Request) -> Dict[str, Any]:
    """Declared last in a route, so an unauthorized request learns nothing about its body."""
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError):
        body = None
    if type(body) is not dict:
        raise HTTPException(status_code=400, detail=_INVALID_JSON)
    return body


def _sso_link_call(function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except access_service.AccessDenied as error:
        raise _account_error(error) from None


@app.get("/api/admin/users/by-id/{user_id}/sso-link")
def sso_link_preview(user_id: int, current_user: Dict[str, Any] = Depends(get_current_admin_user)):
    """Preview an account's SSO link: state, consequences, allowed actions and confirm tokens."""
    return JSONResponse(_sso_link_call(access_service.sso_link_preview, current_user, user_id), headers=_NO_STORE)


@app.get("/api/admin/users/by-id/{user_id}/sso-link/candidates")
def sso_link_candidates(user_id: int, current_user: Dict[str, Any] = Depends(get_current_admin_user)):
    """SSO accounts that can be merged into this local account."""
    return JSONResponse(_sso_link_call(access_service.sso_link_candidates, current_user, user_id), headers=_NO_STORE)


@app.post("/api/admin/users/by-id/{user_id}/sso-link")
def create_sso_link(
    user_id: int,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
    _same_origin: None = Depends(require_same_origin),
    body: Dict[str, Any] = Depends(_sso_link_body),
):
    """Link a local account: merge an SSO duplicate (L1) or wait for the first SSO sign-in (L2)."""
    mode = body.get("mode")
    if mode == "merge":
        result = _sso_link_call(
            access_service.link_sso_merge,
            current_user,
            user_id,
            source_id=body.get("source_id"),
            confirm=body.get("confirm"),
            confirm_username=body.get("confirm_username"),
        )
    elif mode == "pending":
        result = _sso_link_call(
            access_service.link_sso_pending,
            current_user,
            user_id,
            email=body.get("email"),
            days=body.get("days"),
            confirm=body.get("confirm"),
        )
    else:
        raise HTTPException(
            status_code=400, detail={"code": "INVALID_LINK_MODE", "message": "mode must be merge or pending."}
        )
    return JSONResponse(result, headers=_NO_STORE)


@app.delete("/api/admin/users/by-id/{user_id}/sso-link")
def delete_sso_link(
    user_id: int,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
    _same_origin: None = Depends(require_same_origin),
    body: Dict[str, Any] = Depends(_sso_link_body),
):
    """Cancel a pending link, remove a retained link, or unlink an SSO account back to local."""
    password = password_hash = None
    if "password" in body:
        password = body["password"]
        if not isinstance(password, str) or not password.strip():
            raise HTTPException(
                status_code=400, detail={"code": "PASSWORD_REQUIRED", "message": "A temporary password is required."}
            )
        # The admin-reset validator and its 422 shape; hashing stays outside the publication locks.
        _enforce_password_policy(password)
        password_hash = hash_password(password)
    result = _sso_link_call(
        access_service.unlink_sso,
        current_user,
        user_id,
        confirm=body.get("confirm"),
        password_hash=password_hash,
        password=password,
    )
    return JSONResponse(result, headers=_NO_STORE)


def _validate_role_grants(roles: list[str]) -> dict:
    """Validate requested grants while the caller holds role_grants_lock.

    Returns the configuration they were validated against, for the write to confirm.
    """
    config = load_config(force_reload=True)
    try:
        access_service.validate_role_grants(roles, config)
    except access_service.AccessDenied as error:
        raise _account_error(error) from None
    return config


@app.post("/api/admin/users")
def create_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    is_admin: bool = Form(False),
    allowed_roles: str = Form("", description="Comma-separated list of allowed role names"),
    must_change_password: bool = Form(True, description="Force user to change password on next login"),
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Create a new user (admin only)"""
    try:
        access_service.validate_new_username(username)
    except access_service.InvalidUsername as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if get_user_by_username(username):
        raise HTTPException(status_code=400, detail="User already exists")
    _enforce_password_policy(password)
    submitted_password = password

    # Hash password
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        password = password_bytes[:72].decode("utf-8", errors="ignore")

    # Hash password using auth module
    hashed_password = hash_password(password)

    # Parse allowed roles
    roles_list = [r.strip() for r in allowed_roles.split(",") if r.strip()] if allowed_roles else []

    def create() -> None:
        with users_module.role_grants_lock:
            config = _validate_role_grants(roles_list)
            _enforce_password_policy(submitted_password, config)
            try:
                users_module.create_user(
                    username,
                    hashed_password,
                    is_admin=is_admin,
                    allowed_roles=roles_list,
                    must_change_password=must_change_password,
                    password_set_via=PASSWORD_SET_VIA_UI,
                    config=config,
                )
            except access_service.InvalidUsername as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="User already exists") from exc

    access_service.retry_on_configuration_change(create)
    return {"message": "User created successfully", "username": username}


class AdminResetPasswordRequest(BaseModel):
    """Body for PUT /api/admin/users/{username}/password."""

    password: str = Field(..., min_length=1, description="New password")
    must_change_password: bool = Field(
        default=True,
        description=(
            "Force the user to change this password on next login. "
            "Default True (paranoid). Set False for service accounts."
        ),
    )


class AdminResetPasswordResponse(BaseModel):
    """Response for PUT /api/admin/users/{username}/password."""

    message: str


@app.put("/api/admin/users/{username}/password", response_model=AdminResetPasswordResponse)
def update_user_password(
    request: Request,
    username: str,
    payload: AdminResetPasswordRequest,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
) -> AdminResetPasswordResponse:
    """Update user password (admin only)"""
    # Pydantic's min_length=1 catches empty strings (returns 422). This catches
    # whitespace-only passwords like "   " which pass min_length but are invalid.
    if len(payload.password.strip()) == 0:
        raise HTTPException(status_code=400, detail="Password cannot be empty")

    if not get_user_by_username(username):
        raise HTTPException(status_code=404, detail="User not found")

    _enforce_password_policy(payload.password)

    # Hash password using auth module
    hashed_password = hash_password(payload.password)

    def reset() -> None:
        config = config_module.load_config()
        _enforce_password_policy(payload.password, config)
        access_service.update_account(
            current_user,
            username,
            {
                "password_hash": hashed_password,
                "must_change_password": payload.must_change_password,
                "password_set_via": PASSWORD_SET_VIA_UI,
            },
            config=config,
        )

    try:
        access_service.retry_on_configuration_change(reset)
    except access_service.AccessDenied as error:
        raise _account_error(error) from None

    return AdminResetPasswordResponse(message=f"Password updated successfully for user {username}")


class ChangePasswordRequest(BaseModel):
    """Body for self-service password change at PUT /api/me/password."""

    current_password: str = Field(..., min_length=1, description="The user's current password")
    new_password: str = Field(..., min_length=1, description="The new password to set")


TokenName = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[^\x00]+$")]


class CreateTokenRequest(BaseModel):
    """Body for POST /api/me/tokens — create an API token for the current user."""

    name: TokenName
    is_read_only: bool = True
    max_read_bytes: int = Field(
        default=access_service.DEFAULT_TOKEN_READ_BYTES, ge=1, le=access_service.MAX_READ_BYTES_CEILING
    )


class AdminCreateTokenRequest(CreateTokenRequest):
    """Body for POST /api/admin/tokens — admin creates a token on behalf of a user."""

    user_id: int = Field(..., gt=0)
    # The owner's username as the admin picked it: issuance is refused when the id now
    # belongs to someone else (SQLite reuses the id of a deleted account).
    username: Optional[str] = Field(default=None, min_length=1, max_length=255)


class UpdateTokenRequest(BaseModel):
    """Body for PUT /api/me/tokens/{id} and PUT /api/admin/tokens/{id}.

    All fields optional — the service rejects empty bodies with 400
    'no fields to update' and out-of-range max_read_bytes with 400
    'max_read_bytes out of range'. Range bounds intentionally NOT enforced at
    the Pydantic layer so the contract is a single 400 error from the service,
    not a 422 from validation.
    """

    name: TokenName | None = None
    is_read_only: Optional[bool] = None
    max_read_bytes: Optional[int] = None


@app.put("/api/me/password")
def change_my_password(
    payload: ChangePasswordRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Self-service password change.

    Requires the user's current password in addition to a valid auth cookie + CSRF
    token, so an attacker who steals the cookie still cannot lock the user out
    without also knowing the current password.
    """
    try:
        access_service.change_own_password(
            current_user,
            payload.current_password,
            payload.new_password,
            policy=config_module.load_config(force_reload=False),
        )
    except access_service.AccessDenied as error:
        raise _account_error(error) from None
    return {"ok": True}


class UpdateDefaultRolePayload(BaseModel):
    role: Optional[str] = None


class UpdateDefaultRoleResponse(BaseModel):
    default_role: Optional[str]


@app.put("/api/me/default-role", response_model=UpdateDefaultRoleResponse)
def update_my_default_role(
    payload: UpdateDefaultRolePayload,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
) -> UpdateDefaultRoleResponse:
    """Set the authenticated user's default role.

    Payload: {"role": "<role-name>" | null}. `null` clears the explicit choice
    so the computed fallback applies (first of allowed_roles, or null).
    Returns 400 if the role is not in the user's allowed set.
    """
    from another_s3_manager.users import (
        update_user as users_update_user_role,
    )
    from another_s3_manager.users import (
        validate_default_role_choice,
    )

    def choose() -> None:
        config = load_config()
        try:
            # The same admin-vs-user resolution GET /api/me reports.
            validate_default_role_choice(payload.role, access_service.allowed_roles(current_user, config))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        try:
            users_update_user_role(current_user["username"], default_role=payload.role, config=config)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    access_service.retry_on_configuration_change(choose)
    return UpdateDefaultRoleResponse(default_role=payload.role)


# ---------------------------------------------------------------------------
# Token CRUD helpers
# ---------------------------------------------------------------------------


def _serialize_token(t, owner_username: Optional[str] = None) -> dict:
    """Serialize an ApiToken ORM row to a plain dict (no token_hash, no plaintext)."""

    # SQLite drops tzinfo on storage even though our DateTime columns declare
    # timezone=True; values come back naive. Since we always *write* UTC
    # (access.tokens._utcnow → datetime.now(UTC)), force a 'Z' suffix on the
    # serialized ISO so the browser parses it as UTC instead of local time.
    # Without this, the React UI showed "Last used 2 hours ago" right after
    # using a token from a UTC+2 browser.
    def _iso_utc(d):
        if d is None:
            return None
        if d.tzinfo is not None:
            return d.isoformat()
        return d.isoformat() + "Z"

    out = {
        "id": t.id,
        "name": t.name,
        "is_read_only": t.is_read_only,
        "max_read_bytes": t.max_read_bytes,
        "created_at": _iso_utc(t.created_at),
        "last_used_at": _iso_utc(t.last_used_at),
        "revoked_at": _iso_utc(t.revoked_at),
    }
    if owner_username is not None:
        out["owner_username"] = owner_username
    return out


# ---------------------------------------------------------------------------
# /api/me/tokens  (self-service)
# ---------------------------------------------------------------------------


@app.get("/api/me/tokens")
def get_my_tokens(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List active API tokens for the authenticated user.

    Returns tokens, used count, and per-user limit. Never returns token_plaintext.
    """
    try:
        tokens, used, limit = access_service.list_account_tokens(current_user)
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error) from None
    return {"tokens": [_serialize_token(t) for t in tokens], "used": used, "limit": limit}


@app.post("/api/me/tokens")
def create_my_token(
    payload: CreateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Create a new API token for the authenticated user.

    Returns token metadata + token_plaintext exactly once. Store it immediately —
    it cannot be retrieved again.
    """
    try:
        token, plaintext = access_service.create_account_token(current_user, **payload.model_dump())
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error) from None
    return {**_serialize_token(token), "token_plaintext": plaintext}


@app.delete("/api/me/tokens/{token_id}")
def delete_my_token(
    token_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Revoke one of the authenticated user's own tokens.

    Returns 403 if the token belongs to another user, 404 if not found.
    """
    try:
        access_service.revoke_account_token(current_user, token_id)
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error, revoke=True) from None
    return {"ok": True}


@app.put("/api/me/tokens/{token_id}")
def update_my_token(
    token_id: int,
    payload: UpdateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Update editable metadata (name, is_read_only, max_read_bytes) on the user's own token.

    Returns 400 on empty body or out-of-range max_read_bytes, 403 for non-owner,
    404 for missing or revoked tokens, 409 on name collision.
    """
    try:
        updated, _ = access_service.update_account_token(current_user, token_id, **payload.model_dump())
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error) from None
    return _serialize_token(updated)


# ---------------------------------------------------------------------------
# /api/admin/tokens  (admin-only)
# ---------------------------------------------------------------------------


@app.get("/api/admin/tokens")
def admin_list_tokens(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List all active API tokens across all users (admin only).

    Each entry includes owner_username for display in the admin panel.
    """
    try:
        rows = access_service.list_all_account_tokens(current_user)
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error) from None
    return {"tokens": [_serialize_token(t, owner_username=username) for t, username in rows]}


@app.post("/api/admin/tokens")
def admin_create_token(
    payload: AdminCreateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Create an API token on behalf of any user (admin only).

    Requires user_id (not username) in the request body; the caller (SPA)
    must resolve username→id from the users list before calling this endpoint.
    """
    try:
        token, plaintext = access_service.create_account_token(
            current_user,
            target_user_id=payload.user_id,
            owner_username=payload.username,
            **payload.model_dump(exclude={"user_id", "username"}),
        )
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error, admin=True) from None
    return {**_serialize_token(token), "token_plaintext": plaintext}


@app.delete("/api/admin/tokens/{token_id}")
def admin_delete_token(
    token_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Revoke any token regardless of owner (admin only)."""
    try:
        access_service.revoke_account_token(current_user, token_id, as_admin=True)
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error, revoke=True) from None
    return {"ok": True}


@app.put("/api/admin/tokens/{token_id}")
def admin_update_token(
    token_id: int,
    payload: UpdateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Admin endpoint: update any token's editable metadata regardless of owner.

    Returns the same shape as the admin list (`owner_username` included) so the
    SPA can patch its cache in place. 400 on bad input, 404 on missing/revoked,
    409 on name collision.
    """
    try:
        updated, owner_username = access_service.update_account_token(
            current_user, token_id, as_admin=True, **payload.model_dump()
        )
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except access_service.TokenError as error:
        raise map_web_token_error(error, admin=True) from None
    return _serialize_token(updated, owner_username=owner_username)


async def _request_form(request: Request) -> FormData:
    return await request.form()


@app.put("/api/admin/users/{username}")
def update_user(
    username: str,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
    form: FormData = Depends(_request_form),
):
    """Update user permissions (admin only).

    Reads multipart form fields manually via request.form() instead of
    `is_admin: Optional[str] = Form(None)` because FastAPI coerces an
    EMPTY field value to None, making it impossible to distinguish
    "field omitted" from "field present but empty" — which broke
    "clear all roles for a user" (the empty string fell through the
    `if allowed_roles is not None` guard and the row never updated).
    """
    is_admin_raw = form.get("is_admin")
    allowed_roles_raw = form.get("allowed_roles")

    if not get_user_by_username(username):
        raise HTTPException(status_code=404, detail="User not found")

    # Coerce only when the form value is a non-empty string. An empty value
    # ("is_admin=") would otherwise fall through `is not None` and silently
    # demote the target user, since str("").lower() != "true" → False.
    is_admin: Optional[bool] = None
    if is_admin_raw is not None and str(is_admin_raw) != "":
        is_admin = str(is_admin_raw).lower() == "true"

    update_kwargs: Dict[str, Any] = {}
    if is_admin is not None:
        update_kwargs["is_admin"] = is_admin

    # Presence of the form key means the client wants to set roles — possibly
    # to an empty list. Absence means leave the field alone.
    if "allowed_roles" in form:
        raw = str(allowed_roles_raw or "")
        roles_list = [r.strip() for r in raw.split(",") if r.strip()]
        update_kwargs["allowed_roles"] = roles_list

    if "is_disabled" in form:
        value = form["is_disabled"]
        if value not in ("true", "false"):
            raise HTTPException(status_code=422, detail="is_disabled must be true or false")
        update_kwargs["is_disabled"] = value == "true"

    def update() -> None:
        with users_module.role_grants_lock:
            config = None
            if "allowed_roles" in update_kwargs:
                config = _validate_role_grants(update_kwargs["allowed_roles"])
            try:
                access_service.update_account(current_user, username, update_kwargs, config=config)
            except access_service.AccessDenied as error:
                raise _account_error(error) from None

    if update_kwargs:
        access_service.retry_on_configuration_change(update)

    return {"message": f"User {username} updated successfully"}


@app.put("/api/user/theme")
def update_user_theme(
    request: Request,
    theme: str = Body(..., embed=True, description="Theme preference: 'light' or 'dark' (auto only for initial state)"),
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Update user's theme preference"""
    # Allow only 'light' or 'dark' for manual changes (auto is only for initial state)
    if theme not in ["light", "dark"]:
        raise HTTPException(status_code=400, detail="Theme must be 'light' or 'dark'")

    username = current_user.get("username")
    if not get_user_by_username(username):
        raise HTTPException(status_code=404, detail="User not found")

    # Targeted single-row update — this only touches the caller's own row,
    # not the whole table (load_users()/save_users() would load and rewrite
    # every user just to change one theme preference).
    from another_s3_manager.users import update_user as users_update_user

    try:
        users_update_user(username, theme=theme)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc

    return {"message": f"Theme updated to {theme}", "theme": theme}


@app.delete("/api/admin/users/{username}")
def delete_user(
    request: Request,
    username: str,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Delete a user (admin only)"""
    try:
        access_service.delete_account(current_user, username)
    except access_service.AccessDenied as error:
        raise _account_error(error) from None

    return {"message": f"User {username} deleted successfully"}


@app.get("/api/admin/bans")
def list_bans(current_user: Dict[str, Any] = Depends(get_current_admin_user)):
    """List all banned users (admin only)"""
    bans = load_bans()
    ban_list = []
    import time

    current_time = time.time()
    for username, ban_data in bans.items():
        banned_until = ban_data.get("banned_until", 0)
        remaining = int((banned_until - current_time) / 60)
        ban_list.append(
            {
                "username": username,
                "banned_until": banned_until,
                "banned_at": ban_data.get("banned_at"),
                "reason": ban_data.get("reason"),
                "remaining_minutes": remaining if remaining > 0 else 0,
            }
        )
    return {"bans": ban_list}


@app.delete("/api/admin/bans/{username}")
def unban_user(
    request: Request,
    username: str,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Unban a user (admin only)"""
    if not access_service.unban_user(username):
        raise HTTPException(status_code=404, detail="User is not banned")
    return {"message": f"User {username} unbanned successfully"}


_CONFIG_ETAG = re.compile(r'"asm-config-(0|[1-9][0-9]{0,18})"')


def _config_etag(generation: int) -> str:
    return f'"asm-config-{generation}"'


def _expected_generation(request: Request) -> int | None:
    """The generation in `If-Match`; None without the header (a save over whatever is stored)."""
    values = request.headers.getlist("if-match")
    if not values:
        return None
    match = _CONFIG_ETAG.fullmatch(values[0].strip()) if len(values) == 1 else None
    if match is None:
        raise config_module.DocumentError("CONFIG_PRECONDITION_INVALID", "If-Match is not one configuration ETag")
    return int(match[1])


def _set_config_version(response: Response, generation: int) -> None:
    response.headers["ETag"] = _config_etag(generation)
    response.headers["Cache-Control"] = "no-store"


def _config_state_fields(stored: Any, generation: int | None, *, admin: bool) -> Dict[str, Any]:
    """Which configuration GET /api/config shows. A managed file has no generation: nobody saves over it."""
    fields: Dict[str, Any] = {"schema_version": 2, "generation": None if generation is None else str(generation)}
    if admin:
        strict = config_module.storage_endpoint_policy().strict
        kept_private_access = not strict and (stored is None or stored.endpoint_exception)
        fields["configuration"] = {
            "mode": "managed" if stored is None else "database",
            "endpoint_policy": "strict" if strict else "compatible",
            "key_state": "not-needed" if stored is None else stored.key_state,
            "warnings": [
                *(["ENDPOINT_COMPATIBILITY"] if kept_private_access else []),
                *config_module.source_warnings(),
            ],
            # No managed file with such a role is ever in use.
            "endpoint_credentials": [] if stored is None else list(stored.endpoint_credentials),
        }
    return fields


@app.get("/api/config")
def get_config(
    force_reload: bool = Query(False, description="Force reload from file"),
    current_user: Dict[str, Any] = Depends(get_current_user),
    response: Response = None,
):
    """Get current configuration (filtered by user permissions)."""
    config = load_config(force_reload=force_reload)
    if getattr(config, "stored", None) is not None:
        _set_config_version(response, config.authority.value)
    return _config_view(config, current_user)


def _config_view(config: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    """The settings as this user may see them: what GET answers, and POST for what it has just stored."""
    is_admin = current_user.get("is_admin", False)
    # Only a stored configuration has a generation and roles that can be unavailable.
    stored = getattr(config, "stored", None)
    generation = None if stored is None else config.authority.value
    version_fields = _config_state_fields(stored, generation, admin=is_admin)

    # Check if deletion is disabled (from environment variable or config)
    disable_deletion = config_module.is_deletion_disabled(config)

    # Get enable_lazy_loading from the configuration, fallback to environment variable, then default
    enable_lazy_loading = config.get("enable_lazy_loading")
    if enable_lazy_loading is None:
        enable_lazy_loading = os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true"
    else:
        enable_lazy_loading = bool(enable_lazy_loading)

    # Limits resolve config → env → default in config.py, their single home.
    max_file_size = resolve_max_file_size(config)
    max_client_load = config_module.resolve_max_client_load(config)

    # Resolve presigned URL TTL bounds (config → env → hardcoded defaults).
    presigned_url_default_ttl, presigned_url_max_ttl = resolve_presigned_ttls(config)
    # Show the default the routes actually grant (Storage clamps it into [floor, max]).
    presigned_url_default_ttl = storage.clamp_presigned_ttl(presigned_url_default_ttl, presigned_url_max_ttl)

    env_role_names = config_module.env_role_names()

    # Create a safe copy without secret credentials
    def sanitize_role(role: Dict[str, Any]) -> Dict[str, Any]:
        """Remove sensitive secret credentials from role (keep access_key_id as it's not secret)"""
        unavailable = config.unavailable_roles.get(role.get("name")) if stored is not None else None
        if unavailable is not None and is_admin:
            # What is stored, to be repaired or sent back unchanged, not the placeholder others see.
            role = stored.unavailable_definitions[role["name"]]
        sanitized = role.copy()
        # Remove every role secret completely from the API response (don't show it at all).
        for key in config_module.ROLE_SECRET_FIELDS:
            sanitized.pop(key, None)
        if role.get("sse_kms_key_id"):
            # Response-only: the Roles form shows "keep current" instead of the hidden key ID.
            sanitized["sse_kms_key_id_set"] = True
        if role.get("name") in env_role_names:
            # Response-only, like is_read_only: the SPA leaves these roles out of saves.
            sanitized["managed_by_env"] = True
        sanitized["available"] = unavailable is None
        if stored is not None:
            if unavailable is not None:
                sanitized["unavailable_code"] = unavailable[0]
            if is_admin and role.get("name") not in env_role_names:
                sanitized["sse_approved"] = role.get("name") in stored.approved_roles
                if unavailable is not None:
                    sanitized["unavailable_reason"] = unavailable[1]
        # Keep access_key_id, role_arn and profile_name as they're not sensitive
        return sanitized

    # If user is admin, return config but without credentials
    if is_admin:
        from another_s3_manager.constants import get_data_dir

        # default_role removed from config in Phase 6a-4 (now per-user via /api/me).
        # effective_role falls back to the first configured role for the vanilla UI;
        # React UI reads per-user default_role from /api/me instead.
        roles_list = config.get("roles", [])
        effective_role = roles_list[0].get("name", "") if roles_list else ""

        safe_config = {
            **version_fields,
            "auth": config.get("auth", {}),
            "mcp_oauth": config.get("mcp_oauth", {}),
            "auth_runtime": access_service.oidc_runtime(config),
            "roles": [sanitize_role(role) for role in config.get("roles", [])],
            "current_role": effective_role,  # Computed value for frontend (not stored in config)
            "disable_deletion": disable_deletion,
            "enable_lazy_loading": enable_lazy_loading,
            "max_file_size": max_file_size,
            "max_client_load": max_client_load,
            "move_max_objects": config_module.resolve_move_max_objects(config),
            "presigned_url_default_ttl": presigned_url_default_ttl,
            "presigned_url_max_ttl": presigned_url_max_ttl,
            "preview_text_extensions": config.get("preview_text_extensions", []),
            "upload_inline_extensions": config.get("upload_inline_extensions", []),
            "data_dir": str(get_data_dir()),  # Return current DATA_DIR value (read-only)
            "is_read_only": stored is None,  # the operator's file is never written
            "password_min_length": config.get("password_min_length", 0),
            "password_min_uppercase": config.get("password_min_uppercase", 0),
            "password_min_lowercase": config.get("password_min_lowercase", 0),
            "password_min_digits": config.get("password_min_digits", 0),
            "password_min_special": config.get("password_min_special", 0),
            # MCP server fields (Phase 5)
            "mcp_enabled": config.get("mcp_enabled", True),
            "mcp_disable_writes": config.get("mcp_disable_writes", False),
            "mcp_text_extensions": config.get("mcp_text_extensions", []),
            "mcp_global_max_read_bytes": config_module.resolve_global_read_cap(config),
            "mcp_summary_max_keys": config.get("mcp_summary_max_keys", 50_000),
            "mcp_summary_prefix_scan_pages": config.get("mcp_summary_prefix_scan_pages", 20),
            "mcp_list_page_size": config.get("mcp_list_page_size", 1000),
            "mcp_list_max_page_size": config.get("mcp_list_max_page_size", 10_000),
        }
        return safe_config

    # For regular users, filter roles by permissions
    user = get_user_by_username(current_user.get("username"))
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Get allowed roles for this user
    allowed_roles = users_module.effective_allowed_roles(
        user.get("allowed_roles", []), {r["name"] for r in config.get("roles", []) if r.get("name")}
    )
    if not allowed_roles:
        # No roles allowed, return empty config with all required fields
        return {
            **version_fields,
            "roles": [],
            "current_role": "",
            "disable_deletion": disable_deletion,
            "enable_lazy_loading": enable_lazy_loading,
            "max_file_size": max_file_size,
            "max_client_load": max_client_load,
            "move_max_objects": config_module.resolve_move_max_objects(config),
            "presigned_url_default_ttl": presigned_url_default_ttl,
            "presigned_url_max_ttl": presigned_url_max_ttl,
            "preview_text_extensions": config.get("preview_text_extensions", []),
            "upload_inline_extensions": config.get("upload_inline_extensions", []),
        }

    # Filter roles and sanitize
    filtered_roles = [sanitize_role(role) for role in config.get("roles", []) if role.get("name") in allowed_roles]

    # default_role removed from config in Phase 6a-4 (now per-user via /api/me).
    # React UI reads per-user default_role from /api/me; vanilla UI falls back to first allowed role.
    effective_role = allowed_roles[0] if allowed_roles else ""

    return {
        **version_fields,
        "roles": filtered_roles,
        "current_role": effective_role,
        "disable_deletion": disable_deletion,
        "enable_lazy_loading": enable_lazy_loading,
        "max_file_size": max_file_size,
        "max_client_load": max_client_load,
        "move_max_objects": config_module.resolve_move_max_objects(config),
        "presigned_url_default_ttl": presigned_url_default_ttl,
        "presigned_url_max_ttl": presigned_url_max_ttl,
        "preview_text_extensions": config.get("preview_text_extensions", []),
        "upload_inline_extensions": config.get("upload_inline_extensions", []),
    }


@app.get("/api/config/export")
def export_config(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Download the settings without secrets and environment roles (admin only)."""
    if not current_user.get("is_admin", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required to export configuration"
        )

    return Response(
        content=config_module.redacted_export(),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=config.redacted.json", "Cache-Control": "no-store"},
    )


def _publish_config(request: Request, body: bytes, response: Response, actor: Dict[str, Any]) -> Dict[str, Any]:
    """Save the settings into the database, if they are still the ones named by `If-Match`."""
    expected = _expected_generation(request)
    # Read again from the raw body: FastAPI's parser accepts repeated keys and NaN.
    new = config_module.parse_settings(body)
    try:
        published = config_module.publish_web_update(new, actor=actor, expected_generation=expected)
    except config_module.ConfigUpdateError as error:
        raise HTTPException(error.status_code, detail=error.detail) from None
    except access_service.AuthenticationError as error:
        raise _token_actor_error(error) from None
    except AccessDenied as error:
        raise _account_error(error) from None
    _set_config_version(response, published.generation)
    return {
        "message": "Configuration updated successfully",
        "removed_mapping_rules": list(published.removed_mapping_rules),
        "generation": str(published.generation),
        # The page continues from this answer: a document it rebuilt itself would bring back
        # what the publication removed.
        "config": _config_view(published.snapshot, actor),
    }


@app.post("/api/config")
async def update_config(
    request: Request,
    config: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
    response: Response = None,
):
    """Save the settings (admin only). In managed mode the operator's file is the only way to change them."""
    # Only admins can update config
    if not current_user.get("is_admin", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required to update configuration"
        )

    return await run_in_threadpool(_publish_config, request, await request.body(), response, current_user)


def _s3_error_to_http(error: S3OperationError) -> HTTPException:
    """Map a typed S3 error to an HTTPException with structured detail.

    Detail shape: ``{"code": <boto code>, "message": <human-readable>}``.
    Frontend reads ``message`` for display and ``code`` for per-code UI hints
    (e.g. "Open admin to fix" when code == "InvalidRegion").
    """
    if isinstance(error, (MoveError, PartialDeleteError)):
        return HTTPException(status_code=error.http_status, detail=error.detail())
    return HTTPException(
        status_code=error.http_status,
        detail={"code": error.code, "message": str(error)},
    )


def _delete_access_error(error: AccessDenied, *, early: bool = False) -> HTTPException:
    if early and error.code == "DELETION_DISABLED":
        return HTTPException(status_code=403, detail="File deletion is disabled by administrator")
    if error.code in {"DELETION_DISABLED", "DELETION_DISABLED_FOR_ROLE"}:
        detail = {"code": error.code, "message": error.message}
        deleted = error.details.get("count", 0)
        if deleted:
            detail["count"] = deleted
            detail["message"] = f"{error.message}. {deleted} object(s) were deleted before the change."
        return HTTPException(status_code=403, detail=detail)
    return HTTPException(status_code=403, detail=error.message)


def _require_role(role_name: Optional[str]) -> str:
    """Require an explicit role before dispatching a bucket request."""
    try:
        return access_service.require_role_name(role_name)
    except AccessDenied as error:
        raise HTTPException(
            status_code=400,
            detail={"code": "ROLE_REQUIRED", "message": error.message},
        ) from None


def validate_role_access(role_name: Optional[str], current_user: Dict[str, Any]) -> str:
    """Validate that user has access to the specified role"""
    role_name = _require_role(role_name)

    # Preserve the admin shortcut without a user lookup or config load.
    if current_user.get("is_admin", False):
        return access_service.require_role(role_name, current_user, {})

    # Check if user has access to this role — targeted lookup, not a full-table
    # load_users() scan (this runs on most bucket/file requests for non-admins).
    user = get_user_by_username(current_user.get("username"))
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    try:
        # The original authorization used the authenticated admin flag, not
        # the reloaded user's flag; the lookup supplies only fresh grants.
        return access_service.require_role(role_name, {"allowed_roles": user.get("allowed_roles", [])}, load_config())
    except AccessDenied as error:
        raise HTTPException(status_code=403, detail=str(error)) from None


@app.get("/api/buckets")
async def list_buckets(
    role: Optional[str] = Query(None, description="Role name to use"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """List available S3 buckets - delegates to s3_client.list_buckets_for_role."""
    role = _require_role(role)
    try:
        # list_buckets_for_role does blocking boto3 I/O (list_buckets, or nothing
        # at all if allowed_buckets is configured) — run off the event loop so a
        # slow/unreachable S3 endpoint doesn't stall every other request.
        return await run_in_threadpool(list_buckets_for_role, role, current_user)
    except HTTPException:
        raise
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        # e.g. malformed allowed_buckets, missing credentials, assume_role failure
        logger.error(f"Configuration error when listing buckets: {e}", exc_info=True)
        raise HTTPException(status_code=400, detail=str(e))
    except (ClientError, BotoCoreError) as e:
        # Detect "credentials cannot list all buckets" — common for R2, MinIO scoped tokens,
        # AWS IAM with bucket-scoped policies. Return 403 with actionable guidance pointing
        # the user to the role's "Allowed Buckets" field instead of a raw S3 error.
        error_code = e.response.get("Error", {}).get("Code", "") if hasattr(e, "response") and e.response else ""
        http_status = (
            e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            if hasattr(e, "response") and e.response
            else 0
        )
        if error_code in {"AccessDenied", "Forbidden"} or http_status == 403:
            # Generic message: this role's credentials cannot list all buckets.
            # Frontend layers the role-appropriate CTA on top — admins get an
            # "open admin to fix" button, non-admins get "contact administrator".
            raise HTTPException(
                status_code=403,
                detail=(
                    "Your credentials don't have permission to list all buckets. "
                    "This is normal for scoped tokens (R2, MinIO, AWS IAM with bucket-scoped policies)."
                ),
            )

        error_message = format_boto_error(e)
        raise HTTPException(status_code=500, detail=f"Failed to list buckets: {error_message}")
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        logger.exception("Unexpected error in list_buckets")
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Server error — see server logs"},
        ) from e


@app.get("/api/buckets/{bucket_name}/files")
async def list_files(
    bucket_name: str,
    path: str = Query("", description="Path prefix to list files from"),
    role: Optional[str] = Query(None, description="Role name to use"),
    max_keys: Optional[int] = Query(
        None,
        ge=1,
        le=1000,
        description=(
            "Page size (1..1000). When set, switches the response shape to the "
            "paginated envelope {directories, files, next_token, has_more}."
        ),
    ),
    continuation_token: Optional[str] = Query(
        None,
        max_length=1024,
        description=("Opaque S3 continuation token from a previous response's next_token. Requires max_keys."),
    ),
    client_load: bool = Query(
        False,
        description=(
            "When true, switch to client-load mode: aggregate S3 pages up to "
            "max_client_load (or max_keys if given) and return "
            "{directories, files, truncated, next_token} for the /v2 UI to "
            "paginate client-side."
        ),
    ),
    search: Optional[str] = Query(
        None,
        max_length=1024,
        description=(
            "Server-side name-prefix search (client_load mode only). Lists the "
            "current folder's immediate children whose name starts with this "
            "value. Case-sensitive. Requires client_load=1."
        ),
    ),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """List files and directories.

    Three modes (response shape selected by the query params):
      * Legacy (no `max_keys`, no `client_load`): zip every S3 page into one
        flat envelope `{files, path, total_count}`. Used by the vanilla UI at
        `/` and any external HTTP caller that pre-dates the pagination work.
      * Paginated (`max_keys` set): one S3 call per HTTP request (plus one
        directory-discovery call on the first page). Directories return only
        on the first page (when no `continuation_token`); files paginate via
        S3's `NextContinuationToken`.
      * Client-load (`client_load=1`): aggregate S3 pages up to
        `max_client_load` (or `max_keys` as the chunk size if given) and return
        `{directories, files, truncated, next_token}` for the /v2 UI to hold in
        memory and paginate client-side. Directories only on the first chunk.
    """
    role = _require_role(role)
    try:
        try:
            bucket_name = sanitize_bucket_name(bucket_name)
            path = storage.folder_path(path, mode="strict")
            search_prefix = storage.search_prefix(search)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        if continuation_token is not None and max_keys is None and not client_load:
            raise HTTPException(
                status_code=400,
                detail="continuation_token requires max_keys to be set as well",
            )

        if search_prefix and not client_load:
            raise HTTPException(
                status_code=400,
                detail="search requires client_load=1",
            )

        # All three branches below do blocking boto3 I/O (one or more
        # list_objects_v2 calls) — run off the event loop so a slow bucket
        # listing doesn't stall every other request.
        if client_load:
            cfg = await run_in_threadpool(load_config)
            # env_fallback=False: this listing never read MAX_CLIENT_LOAD (spec D6), kept until unified.
            chunk = max_keys if max_keys is not None else config_module.resolve_max_client_load(cfg, env_fallback=False)
            page = await run_in_threadpool(
                list_objects_client_load_for_role,
                role,
                bucket_name,
                path,
                current_user,
                chunk,
                continuation_token,
                name_prefix=search_prefix,
            )
            return page

        if max_keys is None:
            files = await run_in_threadpool(list_objects_for_role, role, bucket_name, path, current_user)
            return {"files": files, "path": path, "total_count": len(files)}

        page = await run_in_threadpool(
            list_objects_paginated_for_role,
            role,
            bucket_name,
            path,
            current_user,
            max_keys,
            continuation_token,
        )
        return page

    except HTTPException:
        raise
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        error_msg = str(e)
        logger.error(f"Configuration error when listing files: {error_msg}", exc_info=True)
        raise HTTPException(status_code=400, detail=error_msg)
    except (ClientError, BotoCoreError) as e:
        error_code = e.response.get("Error", {}).get("Code", "") if hasattr(e, "response") else ""
        if error_code == "NoSuchBucket":
            raise HTTPException(status_code=404, detail=f"Bucket '{bucket_name}' not found")
        error_message = format_boto_error(e)
        raise HTTPException(status_code=500, detail=f"Failed to list files: {error_message}")
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        logger.exception("Unexpected error in list_files")
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Server error — see server logs"},
        ) from e


@app.post("/api/buckets/{bucket_name}/upload")
async def upload_file(
    request: Request,
    bucket_name: str,
    file: UploadFile = File(...),
    key: str = Form(..., description="S3 object key (path)"),
    role: Optional[str] = Form(None, description="Role name to use"),
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Upload a file to S3 — streams the spooled body via
    s3_client.upload_fileobj_for_role (boto3 managed multipart).

    The _upload_body_guard middleware has already auth-gated this request and
    bounded its declared Content-Length. This handler re-checks the TRUE
    spooled size (defense-in-depth against under-reported Content-Length),
    applies the upload_inline_extensions content-disposition logic, and hands
    the multipart parser's SpooledTemporaryFile to the streaming helper — the
    body is never copied into a bytes object. The helper does role validation,
    bucket-access validation, and metric accounting."""
    role = _require_role(role)
    size: Optional[int] = None
    try:
        # Validate and sanitize inputs
        try:
            bucket_name = sanitize_bucket_name(bucket_name)
            key = storage.object_key(key, mode="strict")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        # config is still needed below for upload_inline_extensions; the size
        # limit itself comes from the shared resolver.
        config = await run_in_threadpool(load_config, force_reload=False)
        max_file_size = await run_in_threadpool(resolve_max_file_size)

        # The multipart parser already spooled the body into `file`
        # (SpooledTemporaryFile: memory under 1 MB, disk above). Starlette
        # populates UploadFile.size while parsing; fall back to seeking the
        # underlying sync file object (cheap — it's a local temp file).
        size = file.size
        if size is None:
            file.file.seek(0, os.SEEK_END)
            size = file.file.tell()
        file.file.seek(0)

        # Defense-in-depth: the middleware bounded the DECLARED Content-Length,
        # but a client can under-report it. Reject on the true spooled size.
        try:
            storage.check_upload_size(size, max_file_size)
        except storage.UploadTooLarge:
            upload_rejected_total.labels(reason="size_limit").inc()
            size_mb = max_file_size / (1024 * 1024)
            raise HTTPException(
                status_code=413, detail=f"File size exceeds maximum allowed size of {size_mb}MB"
            ) from None

        content_disposition = storage.upload_content_disposition(key, config.get("upload_inline_extensions", []))

        # boto3's upload_fileobj is synchronous — run it off the event loop.
        # The helper increments s3_bytes_total (direction="upload") and
        # s3_objects_total (operation="upload") internally — do NOT also
        # increment them here, doing so would double-count.
        await run_in_threadpool(
            upload_fileobj_for_role,
            role,
            bucket_name,
            key,
            file.file,
            current_user,
            content_type=file.content_type or "application/octet-stream",
            content_disposition=content_disposition,
            size=size,
        )
        return {"message": "File uploaded successfully", "key": key}
    except HTTPException:
        raise
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        # Handle errors from s3_client (e.g., assume_role failures, missing credentials)
        error_msg = str(e)
        logger.error(f"Configuration error when uploading file: {error_msg}", exc_info=True)
        raise HTTPException(status_code=400, detail=error_msg)
    except (ClientError, BotoCoreError) as e:
        error_message = format_boto_error(e)
        # Log error details for debugging (without credentials)
        error_code = ""
        error_msg = ""
        error_type = type(e).__name__
        http_status_code = None
        if hasattr(e, "response") and e.response:
            if isinstance(e.response, dict):
                error_code = e.response.get("Error", {}).get("Code", "")
                error_msg = e.response.get("Error", {}).get("Message", "")
                http_status_code = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            elif hasattr(e.response, "get"):
                error_code = (
                    e.response.get("Error", {}).get("Code", "") if hasattr(e.response.get("Error", {}), "get") else ""
                )

        # Special handling for 403/AccessDenied errors
        is_access_denied = error_code == "AccessDenied" or (http_status_code and http_status_code == 403)
        log_level = logger.warning if is_access_denied else logger.error

        log_extra = {
            "bucket": bucket_name,
            "key": key,
            "role": role,
            "error_type": error_type,
            "error_code": error_code,
            "file_size": size,
        }
        if error_msg:
            log_extra["error_message"] = error_msg
        if http_status_code:
            log_extra["http_status_code"] = http_status_code

        log_level(
            f"File upload failed (S3 error{' - Access Denied' if is_access_denied else ''})",
            extra=log_extra,
            exc_info=True,
        )

        # Return 403 status for access denied errors
        status_code = 403 if is_access_denied else 500
        raise HTTPException(status_code=status_code, detail=f"Failed to upload file: {error_message}")
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        # Log error details for debugging (without credentials)
        logger.exception(
            "File upload failed (unexpected error)",
            extra={
                "bucket": bucket_name,
                "key": key,
                "role": role,
                "error_type": type(e).__name__,
                "file_size": size,
            },
        )
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Upload failed — see server logs"},
        ) from e


def get_user_for_download(token: Optional[str] = Query(None), request: Request = None) -> Dict[str, Any]:
    """Try query, Bearer and cookie sessions, preserving legacy fallback."""
    candidates = [token] if token else []
    if request:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            candidates.append(auth_header[7:])
        cookie_token = session_cookie(request)
        if cookie_token:
            candidates.append(cookie_token)
    for candidate in candidates:
        try:
            user = access_service.authenticate_session(candidate, require_subject=True).to_user_dict()
        except (access_service.AuthenticationError, ValueError):
            continue
        if request:
            require_password_current(request, user)
        return user
    status_code, detail, _ = map_web_auth_error("download")
    raise HTTPException(status_code=status_code, detail=detail)


@app.get("/api/buckets/{bucket_name}/download")
async def download_file(
    bucket_name: str,
    path: str = Query(..., description="Path to file to download"),
    role: Optional[str] = Query(None, description="Role name to use"),
    current_user: Dict[str, Any] = Depends(get_user_for_download),
):
    """Download a file from S3 - delegates to s3_client.iter_object_for_role for true streaming."""
    role = _require_role(role)
    try:
        # Validate and sanitize inputs
        try:
            bucket_name = sanitize_bucket_name(bucket_name)
            path = storage.object_key(path, mode="strict")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        # Stream the object via the helper. The helper increments the
        # s3_bytes_total metric (direction="download") exactly once at
        # metadata-fetch time and returns a lazy iterator — MUST NOT be
        # materialized to bytes here so 100MB downloads don't get buffered
        # in process memory.
        #
        # Only the INITIAL call (the blocking GetObject that fetches metadata
        # + the body handle) is offloaded here. The returned body_iter is a
        # plain sync generator handed to StreamingResponse below — Starlette's
        # StreamingResponse already wraps a non-async iterator with
        # iterate_in_threadpool (see starlette/responses.py), so every
        # subsequent body.read() chunk is ALREADY run in the threadpool, one
        # chunk at a time, during stream_response(). Wrapping the whole
        # generator here too would double-hop each chunk through the
        # threadpool for no benefit.
        metadata, body_iter = await run_in_threadpool(iter_object_for_role, role, bucket_name, path, current_user)
        filename = path.split("/")[-1]

        from fastapi.responses import StreamingResponse

        headers = {"Content-Disposition": format_content_disposition(filename)}
        content_length = metadata.get("content_length", 0)
        if content_length:
            headers["Content-Length"] = str(content_length)

        return StreamingResponse(
            body_iter,
            media_type=metadata["content_type"],
            headers=headers,
        )
    except HTTPException:
        raise
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        # Handle errors from s3_client (e.g., assume_role failures, missing credentials)
        # Check if it's a configuration error (contains role_arn or assume role related text)
        error_msg = str(e)
        if "role" in error_msg.lower() or "assume" in error_msg.lower() or "credentials" in error_msg.lower():
            logger.error(f"Configuration error when downloading file: {error_msg}", exc_info=True)
        raise HTTPException(status_code=400, detail=error_msg)
    except (ClientError, BotoCoreError) as e:
        error_code = e.response.get("Error", {}).get("Code", "") if hasattr(e, "response") else ""
        if error_code in {"404", "NoSuchKey"}:
            raise HTTPException(status_code=404, detail=f"File '{path}' not found")
        error_message = format_boto_error(e)
        raise HTTPException(status_code=500, detail=f"Failed to download file: {error_message}")
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        logger.exception("Unexpected error in download_file")
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Download failed — see server logs"},
        ) from e


@app.get("/api/buckets/{bucket_name}/presigned")
async def get_presigned_url(
    bucket_name: str,
    path: str = Query(..., description="Object key to sign"),
    role: Optional[str] = Query(None, description="Role name to use (required)"),
    op: str = Query("get", description="Presign operation; only 'get' is supported"),
    expires_in: Optional[int] = Query(
        None,
        description="Requested URL lifetime in seconds. Defaults to the configured "
        "default; must be between 60 and the configured maximum.",
    ),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Return a presigned URL for sharing or browser-side display.

    The signed URL embeds the role's credentials. Lifetime is the configured
    default unless `expires_in` is given, which must be between 60s and the
    configured maximum (out-of-range values are rejected with 400, not clamped).
    The response echoes the granted `expires_in` and, for
    STS-backed roles (assume_role / profile) asked for more than 1h, a `warning`
    that the link may expire when the role's session ends.

    `role` is required. The frontend always passes it explicitly. Direct API
    callers that omit it get a structured HTTP 400 response.
    """
    from datetime import datetime, timedelta, timezone

    role = await run_in_threadpool(validate_role_access, role, current_user)
    if op != "get":
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported op: {op!r} (only 'get' is supported)",
        )

    # Resolve configured TTL bounds (config → env → default, clamped to ceiling).
    # Validate expires_in before bucket/path sanitization so callers get a clean
    # INVALID_EXPIRES_IN error even when bucket name shorthand is used in tests.
    config = await run_in_threadpool(load_config, force_reload=False)
    default_ttl, max_ttl = resolve_presigned_ttls(config)

    try:
        granted_ttl = storage.grant_presigned_ttl(
            expires_in, default_ttl=default_ttl, max_ttl=max_ttl, out_of_range="reject"
        )
    except storage.PresignedTtlOutOfRange as error:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "INVALID_EXPIRES_IN",
                "message": f"expires_in must be between {error.minimum} and {error.maximum} seconds",
            },
        ) from None

    try:
        bucket_name = sanitize_bucket_name(bucket_name)
        path = storage.object_key(path, mode="strict")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Validate the role belongs to the user; on success, validated_role is the
    # canonical role string the helper expects.
    validated_role = role

    try:
        # Both the presign DNS check and STS credential refresh can block.
        url = await run_in_threadpool(
            s3_generate_presigned_url_for_role,
            validated_role,
            bucket_name,
            path,
            current_user,
            expires_in=granted_ttl,
        )
    except RoleNotFoundError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except storage.PresignUnavailable as e:
        raise HTTPException(status_code=409, detail={"code": e.code, "message": str(e)}) from None
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (ClientError, BotoCoreError) as e:
        raise HTTPException(status_code=500, detail=format_boto_error(e))
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        logger.exception("Unexpected error in get_presigned_url")
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Presigned URL generation failed — see server logs"},
        ) from e

    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=granted_ttl)).isoformat()
    response: Dict[str, Any] = {
        "url": url,
        "expires_at": expires_at,
        "expires_in": granted_ttl,
    }
    if granted_ttl > PRESIGNED_STS_WARNING_THRESHOLD and await run_in_threadpool(
        role_uses_temporary_credentials, validated_role
    ):
        response["warning"] = (
            "This role uses temporary credentials — the link may stop working earlier, when the role's session expires."
        )
    return response


@app.delete("/api/buckets/{bucket_name}/files")
async def delete_file(
    request: Request,
    bucket_name: str,
    path: str = Query(..., description="Path to file or directory to delete"),
    role: Optional[str] = Query(None, description="Role name to use"),
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Delete a file or recursively delete a directory from S3"""
    role = _require_role(role)
    # Check if deletion is disabled (from environment variable or config)
    try:
        access_service.require_delete(None, await run_in_threadpool(load_config, force_reload=False))
    except AccessDenied as error:
        if error.code == "DELETION_DISABLED":
            raise _delete_access_error(error, early=True) from None
    try:
        # Validate and sanitize inputs. storage.delete_target keeps the trailing "/"
        # directory-delete signal (recursive vs. exact single-key delete) and
        # refuses the bucket root.
        try:
            bucket_name = sanitize_bucket_name(bucket_name)
            path = storage.delete_target(path, mode="strict")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        # The role-specific delete policy is enforced inside delete_object_for_role,
        # after its role/bucket access check and before every delete call.
        # Delegate to s3_client.delete_object_for_role. The helper does its own
        # role/bucket access validation, recursively deletes everything under
        # `path` when it ends with "/", otherwise deletes exactly that one key
        # (no prefix matching), and raises FileNotFoundError when nothing
        # matches. Returns {"message": ..., "count": N}. Blocking boto3 I/O
        # (list + delete_object(s)) — offloaded so a large recursive delete
        # doesn't stall the event loop.
        return await run_in_threadpool(delete_object_for_role, role, bucket_name, path, current_user)
    except HTTPException:
        raise
    except AccessDenied as error:
        raise _delete_access_error(error) from None
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        # Handle errors from s3_client (e.g., assume_role failures, missing credentials)
        # Check if it's a configuration error (contains role_arn or assume role related text)
        error_msg = str(e)
        if "role" in error_msg.lower() or "assume" in error_msg.lower() or "credentials" in error_msg.lower():
            logger.error(f"Configuration error when deleting file: {error_msg}", exc_info=True)
        raise HTTPException(status_code=400, detail=error_msg)
    except (ClientError, BotoCoreError) as e:
        error_message = format_boto_error(e)
        raise HTTPException(status_code=500, detail=f"Failed to delete: {error_message}")
    except S3OperationError as e:
        raise _s3_error_to_http(e) from e
    except Exception as e:
        config_module.reraise_config_invalid(e)
        logger.exception("Unexpected error in delete_file")
        raise HTTPException(
            status_code=500,
            detail={"code": "INTERNAL", "message": "Delete failed — see server logs"},
        ) from e


class FolderRequest(BaseModel):
    model_config = {"extra": "forbid", "strict": True}
    path: str

    @field_validator("path")
    @classmethod
    def validate_folder_path(cls, value):
        return storage.new_folder_path(value)


class MoveStartRequest(move_jobs.MoveRequest):
    plan_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    operation_id: str = Field(max_length=1024)

    @field_validator("operation_id")
    @classmethod
    def validate_operation_id(cls, value):
        return str(uuid.UUID(value))


class FolderResponse(BaseModel):
    path: str


class MoveStartResponse(BaseModel):
    job_id: str


class MoveFailure(BaseModel):
    code: str
    message: str
    phase: str
    key: str | None


class MovePreflightResponse(BaseModel):
    plan_fingerprint: str
    objects: int
    bytes: int
    largest: int
    conflicts: list[MoveFailure]
    blocked_reason: str | None


class MoveJobResponse(MoveStartResponse):
    delete_started: bool
    state: str
    phase: str
    done: int
    total: int
    bytes_done: int
    bytes_total: int
    removed: int
    failures: list[MoveFailure]
    failures_total: int
    failures_stored: int
    failures_offset: int
    next_failures_offset: int | None
    result: dict[str, int]


class MoveCleanupResponse(BaseModel):
    removed: int
    failures: list[MoveFailure]


async def _move_payload(request: Request, schema):
    try:
        return schema.model_validate(await request.json())
    except ValidationError as error:
        code = "INVALID_REQUEST"
        for failure in error.errors():
            reason = str(failure.get("ctx", {}).get("error", ""))
            if reason in {"INVALID_NAME", "NAME_DOT_DOT", "INVALID_KEY", "KEY_TOO_LONG"}:
                code = reason
                break
        raise HTTPException(400, detail=MoveError(code).detail()) from None
    except (ValueError, UnicodeError):
        # Pydantic's default response echoes input; storage keys and tokens must not leak.
        raise HTTPException(400, detail=MoveError("INVALID_REQUEST").detail()) from None


async def _move_call(function, *args):
    try:
        return await run_in_threadpool(function, *args)
    except Exception as error:
        config_module.reraise_config_invalid(error)
        safe = safe_move_error(error, "request")
        raise HTTPException(safe.http_status, detail=safe.detail()) from None


def _move_bucket(bucket_name):
    try:
        return sanitize_bucket_name(bucket_name)
    except ValueError:
        raise HTTPException(400, detail=MoveError("INVALID_REQUEST").detail()) from None


@app.post("/api/buckets/{bucket_name}/folders", status_code=201, response_model=FolderResponse)
async def create_folder(
    request: Request,
    bucket_name: str,
    role: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    bucket = _move_bucket(bucket_name)
    await _move_call(move_jobs.require_access, current_user, role, bucket)
    payload = await _move_payload(request, FolderRequest)
    return await _move_call(create_folder_for_role, role, bucket, payload.path, current_user)


@app.post("/api/buckets/{bucket_name}/move/preflight", response_model=MovePreflightResponse)
async def move_preflight(
    request: Request,
    bucket_name: str,
    role: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    bucket = _move_bucket(bucket_name)
    await _move_call(move_jobs.require_access, current_user, role, bucket)
    payload = await _move_payload(request, move_jobs.MoveRequest)
    return await _move_call(move_jobs.registry.preflight, current_user, role, bucket, payload)


@app.post("/api/buckets/{bucket_name}/move", status_code=202, response_model=MoveStartResponse)
async def start_move(
    request: Request,
    bucket_name: str,
    role: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    bucket = _move_bucket(bucket_name)
    await _move_call(move_jobs.require_access, current_user, role, bucket)
    payload = await _move_payload(request, MoveStartRequest)
    move = move_jobs.MoveRequest.model_validate(payload.model_dump(exclude={"operation_id", "plan_fingerprint"}))
    job = await _move_call(
        move_jobs.registry.start, current_user, role, bucket, move, payload.operation_id, payload.plan_fingerprint
    )
    return MoveStartResponse(job_id=job.id)


@app.get("/api/jobs/{job_id}", response_model=MoveJobResponse)
async def get_move_job(
    job_id: str, failures_offset: int = Query(0, ge=0), current_user: dict = Depends(get_current_user)
):
    job = await _move_call(move_jobs.registry.get, job_id, current_user)
    return await _move_call(job.snapshot, failures_offset)


@app.post("/api/jobs/{job_id}/cleanup", response_model=MoveCleanupResponse)
async def cleanup_move_job(
    job_id: str, current_user: dict = Depends(get_current_user), csrf_verified: bool = Depends(verify_csrf_token)
):
    return await _move_call(move_jobs.registry.cleanup, job_id, current_user)


# ============================================================================
# MCP OAuth (1.8.0, ASM-18). Thin adapters over access.*; the rules live in
# access/oauth/. Every path answers 404 unless mcp_oauth.enabled and mcp_enabled.
# ============================================================================

# OAuthError codes the authorize door sends to the SPA error page; fixed codes only, the
# input is never echoed and no redirect goes to an unvalidated URI (C14).
_OAUTH_PAGE_CODES = frozenset(
    {
        "INVALID_REQUEST",
        "UNSUPPORTED_RESPONSE_TYPE",
        "INVALID_SCOPE",
        "INVALID_TARGET",
        "INVALID_CLIENT",
        "CLIENT_NOT_ALLOWED",
        "CLIENT_DOCUMENT_UNAVAILABLE",
        "INVALID_REDIRECT_URI",
        "BUSY",
    }
)
# The one table for the JSON doors (consent API, connected apps): code -> HTTP status.
_OAUTH_JSON_STATUS = {
    "OAUTH_UNAVAILABLE": 404,
    "INVALID_BODY": 400,
    "OAUTH_OTHER_BROWSER": 403,
    "OAUTH_RECENT_SIGN_IN_REQUIRED": 403,
    "OAUTH_NOT_ALLOWED": 403,
    "OAUTH_REQUEST_DECIDED": 409,
    "OAUTH_GRANT_LIMIT": 409,
    "OAUTH_REQUEST_EXPIRED": 410,
    "GRANT_NOT_FOUND": 404,
    "BUSY": 503,
}
# The token and revocation doors answer RFC 6749 §5.2 bodies.
_OAUTH_TOKEN_STATUS = {
    "invalid_request": 400,
    "invalid_grant": 400,
    "invalid_scope": 400,
    "invalid_target": 400,
    "unsupported_grant_type": 400,
    "rate_limited": 429,
}
_OAUTH_TOKEN_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache", "Access-Control-Allow-Origin": "*"}
_OAUTH_CORS_PREFLIGHT = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, MCP-Protocol-Version",
    "Access-Control-Max-Age": "600",
}
_OAUTH_NOT_FOUND = {"detail": "Not found"}


def _oauth_answer(error: access_service.OAuthError, door: Literal["authorize", "json", "token"]):
    """Map an OAuthError for one door (spec 14: one table, three answer shapes)."""
    if error.code == "OAUTH_UNAVAILABLE":
        return JSONResponse(_OAUTH_NOT_FOUND, status_code=404)
    if error.redirectable:
        return RedirectResponse(error.redirect, status_code=302, headers=_OIDC_HEADERS)
    if door == "authorize":
        code = error.code if error.code in _OAUTH_PAGE_CODES else "INVALID_REQUEST"
        return RedirectResponse("/oauth/error?code=" + code, status_code=302, headers=_OIDC_HEADERS)
    if door == "token":
        status_code = _OAUTH_TOKEN_STATUS.get(error.code, 400)
        code = "invalid_request" if error.code == "rate_limited" else error.code
        headers = {**_OAUTH_TOKEN_HEADERS, **({"Retry-After": "60"} if status_code == 429 else {})}
        body = {"error": code, **({"error_description": error.description} if error.description else {})}
        return JSONResponse(body, status_code=status_code, headers=headers)
    detail = {"code": error.code, "message": error.description}
    if error.reason:
        detail["reason"] = error.reason
    return JSONResponse({"detail": detail}, status_code=_OAUTH_JSON_STATUS.get(error.code, 400), headers=_OIDC_HEADERS)


def _client_ip(request: Request) -> str:
    """scope["client"] after uvicorn applied FORWARDED_ALLOW_IPS (S6)."""
    return request.client.host if request.client else "unknown"


def _oauth_metadata(document: str, suffix: str):
    try:
        body = access_service.oauth_metadata(document, "/" + suffix if suffix else "")
    except access_service.OAuthError as error:
        return _oauth_answer(error, "json")
    return JSONResponse(body, headers={"Access-Control-Allow-Origin": "*", "Cache-Control": "no-store"})


@app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
@app.get("/.well-known/oauth-protected-resource/{suffix:path}", include_in_schema=False)
def oauth_protected_resource(suffix: str = ""):
    """RFC 9728, also at the host-root form with the base path in the suffix (spec 3.1)."""
    return _oauth_metadata("protected-resource", suffix)


@app.get("/.well-known/oauth-authorization-server", include_in_schema=False)
@app.get("/.well-known/oauth-authorization-server/{suffix:path}", include_in_schema=False)
def oauth_authorization_server(suffix: str = ""):
    """RFC 8414; a suffix other than PUBLIC_URL's path answers 404 (S15)."""
    return _oauth_metadata("authorization-server", suffix)


@app.get("/oauth/authorize", include_in_schema=False)
def oauth_authorize(request: Request):
    """Park the request in memory, bind it to this browser, and open the consent page.

    The request ID travels in the URL fragment, so it never reaches a server or proxy log (S5).
    """
    try:
        start = access_service.start_authorization(request.query_params.multi_items(), _client_ip(request))
    except access_service.OAuthError as error:
        return _oauth_answer(error, "authorize")
    response = RedirectResponse("/oauth/consent#request=" + start.request_id, status_code=302, headers=_OIDC_HEADERS)
    set_oauth_request_cookie(response, start.binding)
    return response


def _oauth_actor_error(error: access_service.AuthenticationError) -> JSONResponse:
    status_code, detail, _ = map_web_auth_error("cookie", error)
    return JSONResponse({"detail": detail}, status_code=status_code)


@app.get("/api/oauth/request", include_in_schema=False)
def oauth_request_read(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """What the consent page shows; the request ID comes in X-OAuth-Request, never the URL."""
    try:
        body = access_service.read_authorization_request(
            current_user, request.headers.get("x-oauth-request"), oauth_request_cookie(request)
        )
    except access_service.OAuthError as error:
        return _oauth_answer(error, "json")
    except access_service.AuthenticationError as error:
        return _oauth_actor_error(error)
    return JSONResponse(body, headers=_OIDC_HEADERS)


def _decision_body(raw: bytes) -> tuple[bool, bool] | None:
    """`{"approve": bool, "allow_write": bool}`; unknown fields or other types are refused."""
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if type(body) is not dict or set(body) - {"approve", "allow_write"}:
        return None
    approve, allow_write = body.get("approve"), body.get("allow_write", False)
    if type(approve) is not bool or type(allow_write) is not bool:
        return None
    return approve, allow_write


@app.post("/api/oauth/decision", include_in_schema=False)
async def oauth_decision(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Approve or deny; answers the client redirect, which the SPA opens with location.assign."""
    parsed = _decision_body(await request.body())
    if parsed is None:
        error = access_service.OAuthError("INVALID_BODY", "Send approve and allow_write as true or false.")
        return _oauth_answer(error, "json")
    approve, allow_write = parsed
    try:
        redirect = await run_in_threadpool(
            access_service.decide_authorization,
            current_user,
            request.headers.get("x-oauth-request"),
            oauth_request_cookie(request),
            approve=approve,
            allow_write=allow_write,
        )
    except access_service.OAuthError as error:
        return _oauth_answer(error, "json")
    except access_service.AuthenticationError as error:
        return _oauth_actor_error(error)
    response = JSONResponse({"redirect": redirect}, headers=_OIDC_HEADERS)
    clear_oauth_request_cookie(response)
    return response


async def _form_pairs(request: Request) -> list[tuple[str, str]] | None:
    """The form-encoded body as (name, value) pairs; None when it is not one."""
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/x-www-form-urlencoded":
        return None
    try:
        return parse_qsl((await request.body()).decode("utf-8"), keep_blank_values=True)
    except (UnicodeDecodeError, ValueError):
        return None


@app.post("/oauth/token", include_in_schema=False)
async def oauth_token(request: Request):
    """Code redemption (PKCE S256) and refresh rotation. No cookie is read; CORS is * without credentials."""
    pairs = await _form_pairs(request)
    if pairs is None:
        return _oauth_answer(access_service.OAuthError("invalid_request", "Send a form-encoded body."), "token")
    try:
        body = await run_in_threadpool(access_service.exchange_token, pairs, _client_ip(request))
    except access_service.OAuthError as error:
        return _oauth_answer(error, "token")
    return JSONResponse(body, headers=_OAUTH_TOKEN_HEADERS)


@app.post("/oauth/revoke", include_in_schema=False)
async def oauth_revoke(request: Request):
    """RFC 7009: either token kind revokes the whole grant; always 200."""
    pairs = await _form_pairs(request)
    try:
        await run_in_threadpool(access_service.revoke_oauth_token, pairs or [], _client_ip(request))
    except access_service.OAuthError as error:
        return _oauth_answer(error, "token")
    return Response(status_code=200, headers=_OAUTH_TOKEN_HEADERS)


@app.options("/oauth/token", include_in_schema=False)
@app.options("/oauth/revoke", include_in_schema=False)
def oauth_preflight():
    return Response(status_code=204, headers=_OAUTH_CORS_PREFLIGHT)


@app.get("/api/me/connected-apps", include_in_schema=False)
def list_my_connected_apps(current_user: Dict[str, Any] = Depends(get_current_user)):
    """The user's MCP apps connected through OAuth, most recently used first."""
    return {"apps": access_service.list_connected_apps(current_user)}


@app.delete("/api/me/connected-apps/{grant_id}", include_in_schema=False)
def disconnect_my_app(
    grant_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    try:
        access_service.disconnect_app(current_user, grant_id)
    except access_service.OAuthError as error:
        return _oauth_answer(error, "json")
    return {"ok": True}


# Mount MCP sub-app at /mcp — must come AFTER all @app.get/@app.post route
# registrations (so the middleware stack is complete) and BEFORE the SPA
# catch-all below: the catch-all is greedy, anything registered after it is
# unreachable. ROUTE ORDERING INVARIANT: API routes -> /mcp mount -> SPA
# catch-all LAST.
from another_s3_manager.mcp_server import get_mcp_app

app.mount("/mcp", get_mcp_app())


# Root React SPA (built by frontend/, bundled into static/app/ by the
# multi-stage Dockerfile). Phase 7 removed the vanilla UI — the SPA owns
# every path, including the old /v2/* URLs (they render the router's 404).
#
# Single catch-all: real files (assets, favicon) are served with the right
# content-type; everything else falls back to index.html so React Router
# handles the URL. Files are read fully into memory and returned via
# Response (not FileResponse) — SPA bundles are <1MB, the cost is
# negligible and it avoids Starlette mount-vs-route ordering bugs
# (https://github.com/encode/starlette/issues/437).
_SPA_DIR = STATIC_DIR / "app"

# Unknown paths under these prefixes 404 as JSON instead of serving
# index.html — an HTML 200 for a typo'd API call reads as success to
# clients and would mask MCP misroutes. (Known routes and the /mcp mount
# win by registration order; this guard covers the UNKNOWN remainder.)
_RESERVED_PREFIXES = ("api/", "mcp/", "oauth/", ".well-known/")
_RESERVED_EXACT = {"api", "mcp", "metrics", "health", "oauth", ".well-known"}
# The two SPA pages under the reserved oauth/ prefix (MCP OAuth consent and error, 1.8.0).
_OAUTH_SPA_DOCUMENTS = frozenset({"oauth/consent", "oauth/error"})


# Pre-Phase-7, bare /mcp worked via Starlette's redirect_slashes (307 to
# /mcp/). The GET catch-all below shadows that mechanism (full match beats
# the redirect fallback; for POST the catch-all's partial match turns into
# a 405). Existing agent configs point at /mcp without a trailing slash, so
# keep the redirect explicit. Methods = MCP streamable-HTTP verbs.
@app.api_route("/mcp", methods=["GET", "POST", "DELETE"], include_in_schema=False)
async def mcp_no_slash_redirect():
    return RedirectResponse(url="/mcp/", status_code=307)


@app.get("/", response_class=HTMLResponse)
def serve_spa_root():
    """Bare / → index.html."""
    return serve_spa("")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    """SPA-aware static handler (see block comment above)."""
    import mimetypes

    from fastapi import Response

    reserved = full_path in _RESERVED_EXACT or full_path.startswith(_RESERVED_PREFIXES)
    if reserved and full_path not in _OAUTH_SPA_DOCUMENTS:
        raise HTTPException(status_code=404, detail="Not found")

    # Block path traversal at the route level (storage path rules are for S3 keys). Only a whole
    # ".." segment is traversal: deep links such as /r/x/b/y/p/report..dir must reload; the
    # resolve() containment check below still guards the file read.
    if full_path.startswith("/") or ".." in re.split(r"[/\\]", full_path):
        raise HTTPException(status_code=400, detail="Invalid path")

    index_file = _SPA_DIR / "index.html"
    if full_path:
        candidate = _SPA_DIR / full_path
        try:
            candidate_resolved = candidate.resolve()
            spa_resolved = _SPA_DIR.resolve()
            # index.html itself always goes through the injected-index branch below.
            if (
                spa_resolved in candidate_resolved.parents
                and candidate.is_file()
                and candidate_resolved != index_file.resolve()
            ):
                content_type, _ = mimetypes.guess_type(str(candidate))
                if not content_type:
                    content_type = "application/octet-stream"
                return Response(content=candidate.read_bytes(), media_type=content_type)
        except (OSError, ValueError):
            pass  # fall through to index.html

    if not index_file.exists():
        raise HTTPException(status_code=404, detail="React SPA not built yet")
    with open(index_file, "r", encoding="utf-8") as f:
        html = web_base.inject_base(f.read(), config_module.base_path())
    return HTMLResponse(content=html, headers=_OIDC_HEADERS if full_path in _PRIVATE_SPA_DOCUMENTS else None)


def _token_actor_error(error):
    """S1: a stale actor on PAT management, or on a configuration save, answers like a stale session."""
    status_code, detail, _ = map_web_auth_error("cookie", error)
    return HTTPException(status_code=status_code, detail=detail)


def _account_error(error):
    status_code, detail, _ = map_web_auth_error("account", error)
    return HTTPException(status_code=status_code, detail=detail)


# Sub-path hosting (ASM-86). Added LAST, so it is the outermost user middleware and wraps
# every @app.middleware above, the routes, the /mcp mount and the SPA catch-all: they all
# see the internal path whether or not the proxy stripped the base. No FastAPI root_path:
# it would keep the base in request.url.path and bypass the path-based guards.
app.add_middleware(web_base.BasePathMiddleware, base_path=lambda: config_module.base_path())


def serve() -> None:
    """The image entry point (`python -m another_s3_manager.main`).

    Startup runs before uvicorn, so a refusal is its CRITICAL lines and a plain exit with
    its code: no lifespan traceback and no uvicorn exit 3.
    """
    global _startup_done
    import uvicorn

    run_startup_tasks()
    _startup_done = True
    host, port = server_address()
    log_level = str(os.getenv("LOG_LEVEL", "info")).lower()
    uvicorn.run(app, host=host, port=port, log_level=log_level)


if __name__ == "__main__":  # pragma: no cover
    serve()
