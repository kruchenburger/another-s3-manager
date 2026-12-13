"""
Another S3 Manager - Lightweight S3 file management interface
Provides file browsing, upload, and deletion capabilities for S3 buckets
"""

from another_s3_manager import access as access_service
from another_s3_manager.access import AccessDenied
from another_s3_manager.logging_setup import configure_logging, install_access_log_filter

configure_logging()

import base64
import json
import logging
import os
import re
import secrets as _secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from alembic import command
from alembic.config import Config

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
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field, ValidationError, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers

import another_s3_manager.config as config_module
from another_s3_manager import move_jobs, storage, web_base
from another_s3_manager import users as users_module
from another_s3_manager.api_tokens import count_active_tokens
from another_s3_manager.auth import (
    apply_oidc_cookie_operations,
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
    oidc_start_error_page,
    oidc_transaction_cookies,
    require_password_current,
    require_same_origin,
    session_cookie,
    set_session_cookie,
    verify_csrf_token,
)
from another_s3_manager.config import load_config, resolve_max_file_size, resolve_presigned_ttls, save_config
from another_s3_manager.constants import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_VERSION,
    DEFAULT_ADMIN_PASSWORD,
    PASSWORD_SET_VIA_UI,
    PRESIGNED_STS_WARNING_THRESHOLD,
    PRESIGNED_URL_HARD_CEILING,
    STATIC_DIR,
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
    save_bans,
    sync_admin_password_from_env,
)
from another_s3_manager.utils import (
    format_boto_error,
    format_content_disposition,
    is_valid_new_role_name,
    sanitize_bucket_name,
    validate_password,
)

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


def _run_alembic_upgrade() -> None:
    """Run `alembic upgrade head` programmatically.

    Looks for alembic.ini and migrations/ in the current working directory.
    Local dev: run from repo root, both are present.
    Docker: WORKDIR /app, Dockerfile copies migrations/ + alembic.ini to /app.
    """
    cwd = Path.cwd()
    alembic_cfg_path = cwd / "alembic.ini"
    if not alembic_cfg_path.exists():
        # Fallback for environments where cwd isn't repo root: try resolving from __file__
        repo_root = Path(__file__).resolve().parent.parent.parent
        alembic_cfg_path = repo_root / "alembic.ini"
        cwd = repo_root
    cfg = Config(str(alembic_cfg_path))
    # Force alembic to materialize `Config.file_config` (its parsed view of alembic.ini) NOW,
    # while `config_file_name` still points at the real file. `file_config` is a
    # `@util.memoized_property`: the FIRST access parses the ini (if `config_file_name` is set)
    # or falls back to a bare, section-only ConfigParser (if it is None) -- and either way, the
    # result is cached on this Config instance forever, unaffected by later reassignments of
    # `config_file_name`. `set_main_option`/`get_main_option` below (and env.py's own
    # `set_main_option("sqlalchemy.url", ...)`) all read/write through this same cached object,
    # so the entire [alembic] section (script_location, prepend_sys_path, etc.) only survives
    # nulling `config_file_name` below because it was materialized from the real ini right here.
    # Without this explicit call, that survival would depend on `set_main_option` two lines down
    # happening to be the thing that triggers the first access -- true today, but a silent trap
    # for anyone reordering this function (verified against alembic 1.18.4: materializing AFTER
    # nulling `config_file_name` yields an empty file_config -- `prepend_sys_path`/
    # `sqlalchemy.url` both come back None instead of the ini's values, no exception raised).
    _ = cfg.file_config
    cfg.set_main_option("script_location", str(cwd / "migrations"))
    # migrations/env.py calls `logging.config.fileConfig(config.config_file_name)` when this
    # attribute is set. fileConfig's stdlib default (disable_existing_loggers=True) sets
    # .disabled = True on EVERY already-created logger not named in alembic.ini's [loggers]
    # section. Migrations run at app startup, after logging is configured and after every
    # module-level `logging.getLogger(__name__)` has run -- so this silently kills every
    # another_s3_manager.* logger AND uvicorn's own loggers (uvicorn.error, uvicorn.access)
    # for the remaining life of the process.
    #
    # alembic.ini's [loggers]/[handlers] sections exist for the standalone `alembic` CLI;
    # when we drive `upgrade` programmatically we have already configured logging ourselves
    # (logging_setup.configure_logging). Clearing config_file_name makes env.py's
    # `if config.config_file_name is not None` guard skip fileConfig() -- alembic's own Config
    # docstring sanctions exactly this ("the call to Python logging.fileConfig() is omitted if
    # the programmatic configuration doesn't actually include logging directives"). This must run
    # AFTER `cfg.file_config` above is materialized (see that comment) -- moving it earlier would
    # silently drop the whole [alembic] section instead of raising.
    cfg.config_file_name = None
    command.upgrade(cfg, "head")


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

    _warn_legacy_config_location()

    # s3manager-compatible environment (ASM-62): refusals stop startup before anything is
    # served; names, booleans and enumerated settings only are logged, never a secret.
    refuse_invalid_s3manager_env()  # already passed at import; repeated for a changed environment
    compat = config_module.env_bootstrap()
    if compat.active:
        for line in compat.warnings:
            logger.warning("s3manager environment: %s", line)
        logger.info(
            "s3manager environment: %d role(s) from environment: %s",
            len(compat.roles),
            ", ".join(role["name"] for role in compat.roles),
        )
    _log_role_encryption()
    refuse_invalid_role_encryption()

    # Sub-path hosting (ASM-86): an invalid BASE_PATH/ROOT_URL, or PUBLIC_URL outside the
    # base with SSO on, stops startup naming the variable.
    base_path = refuse_invalid_base_path()
    if base_path:
        logger.info("serving under base path %s (from %s)", base_path, config_module.resolve_base_path()[1])
        install_access_log_filter(base_path)  # replaces the step-0 filter: /teamx/health is noise too
    _refuse_public_url_outside_base(base_path)

    # 1. DB migrations — must complete before any request hits a model
    try:
        _run_alembic_upgrade()
    except Exception:
        logger.critical("alembic upgrade failed", exc_info=True)
        raise

    # 2. Legacy JSON → SQLite migration (idempotent)
    try:
        from another_s3_manager.migration import migrate_json_if_needed

        migrate_json_if_needed()
    except json.JSONDecodeError:
        logger.critical(
            "Legacy users.json or bans.json is corrupt. Fix or delete the file manually, then restart.",
            exc_info=True,
        )
        sys.exit(1)
    except Exception:
        logger.warning("JSON migration failed; DB is still usable", exc_info=True)

    _report_dangling_role_grants()
    _warn_default_placeholder_yielded()

    # 3. One-time migration: legacy global config.default_role → per-user records
    try:
        _migrate_legacy_default_role()
    except Exception:
        logger.warning("Legacy default_role migration failed; continuing startup", exc_info=True)

    # 4. Admin password: env sync, then the default-password warning.
    #    The sync runs unconditionally — it is a no-op unless the environment governs the
    #    admin password (users.password_set_via == "env") or the operator explicitly set
    #    ADMIN_PASSWORD_FORCE. It also performs the one-time classification of rows that
    #    predate the provenance column. Placed after steps 1-3 so the password_set_via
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
        logger.critical(_compat_default_admin_refusal())
        sys.exit(1)

    if os.getenv("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD) == DEFAULT_ADMIN_PASSWORD:
        logger.warning(
            f"ADMIN_PASSWORD is the default '{DEFAULT_ADMIN_PASSWORD}'. CHANGE IT before exposing "
            "this app — admin is exempt from auto-ban and there is no application-level rate limit "
            "on /api/login."
        )


def _log_role_encryption() -> None:
    """One INFO line per encrypted role (environment and file); never a key or a key ID."""
    try:
        roles = load_config(force_reload=True).get("roles", [])
    except (config_module.ConfigInvalid, ValueError):
        return  # every config read answers with the reason until the file is fixed
    for role in roles:
        summary = config_module.role_encryption_summary(role)
        if summary is not None:
            logger.info("role '%s': server-side encryption %s", role.get("name"), summary)
    # Fail closed per role: the instance starts, that role refuses its S3 requests.
    for name, variable in config_module.missing_sse_keys(roles):
        logger.warning(
            "role %s: SSE-C key variable %s is not set; the role refuses its S3 requests until it is set "
            "(exactly 32 bytes) and ASM restarts",
            name,
            variable,
        )


def refuse_invalid_role_encryption() -> None:
    """Stop with one CRITICAL line when a config.json role's encryption is unsafe or malformed.

    A missing key is only a warning (`_log_role_encryption`); that role refuses its requests.

    Runs in startup, before uvicorn, so the refusal is a plain exit 1 (no lifespan traceback).
    The text names the role and the variable or field, never a key or key ID; it is logged as
    a string so the log redaction filter sees the final text.
    """
    try:
        config_module.check_file_roles_encryption_at_startup()
    except ValueError as error:
        logger.critical("config.json: %s", str(error))
        sys.exit(1)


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
    oidc_settings = access_service.oidc_startup(load_config(force_reload=True))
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
        max_file_size = resolve_max_file_size()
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

        max_body_bytes = resolve_mcp_body_max_bytes()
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
async def config_invalid_handler(request: Request, exc: config_module.ConfigInvalid):
    # The edited config file is never applied; requests that read it are refused until it is fixed.
    return JSONResponse(status_code=503, content={"detail": exc.public_message()})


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

    def _too_large(self):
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
            return await self._too_large()(scope, receive, send)
        body = await _read_bounded_body(receive, self.max_bytes)
        if body is _BODY_DISCONNECTED:
            return
        if body is _BODY_TOO_LARGE:
            return await self._too_large()(scope, receive, send)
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
        cfg = config_module.load_config(force_reload=False)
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
    except config_module.ConfigInvalid as exc:
        return await config_invalid_handler(request, exc)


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
# (the database, or config.json for roles_gauge).
auth_bans_active.set_function(lambda: float(len(load_bans())))
mcp_active_tokens.set_function(lambda: float(count_active_tokens()))
users_gauge.set_function(lambda: float(count_users()))
roles_gauge.set_function(lambda: float(len(load_config(force_reload=False).get("roles", []))))

# Pre-create fixed-enum counter series at 0 so the very first real increment
# is visible to Grafana's increase()/rate() panels (see metrics.py's
# _seed_zero_series docstring). Module-level, like the callbacks above, so it
# runs exactly once per process at import time -- doesn't depend on the ASGI
# server actually entering the `lifespan` async context manager.
_seed_zero_series()


@app.get("/metrics")
async def metrics_endpoint(request: Request):
    """Prometheus metrics exposition endpoint. Optional METRICS_PASSWORD basic auth."""
    _check_metrics_auth(request)
    return Response(content=generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)


# Health endpoint (no auth required)
@app.get("/health")
async def health():
    return {"status": "ok", "version": APP_VERSION}


def _migrate_legacy_default_role() -> None:
    """Copy the legacy global `config.default_role` into compatible user records.

    Runs at startup. Idempotent. Only updates users whose `default_role IS NULL`
    AND who have the legacy role in their `allowed_roles`. Skips silently if
    config has no legacy default. After this migration, `config.default_role`
    is silently ignored on read (the field may still appear in config.json on
    disk — that's fine, harmless legacy data).
    """
    config = load_config()
    legacy_default = config.get("default_role")
    if not legacy_default:
        return

    from another_s3_manager import users  # avoid circular imports

    updated_count = 0
    all_users = users.load_users().get("users", [])
    for user in all_users:
        if user.get("default_role") is None and legacy_default in user.get("allowed_roles", []):
            users.update_user(user["username"], default_role=legacy_default)
            updated_count += 1

    if updated_count > 0:
        logger.info(
            "Migrated legacy config.default_role='%s' to %d user records",
            legacy_default,
            updated_count,
        )


def _enforce_password_policy(password: str) -> None:
    """Reject the request if the password fails the configured policy.

    Raises HTTPException(422) with a structured detail so the frontend can
    render per-requirement checkmarks. Loads the policy from the cached
    config (no file IO unless the cache is cold).
    """
    config = config_module.load_config(force_reload=False)
    failures = validate_password(password, config)
    if failures:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "Password does not meet policy", "failed_requirements": failures},
        )


# ============================================================================
# Routes
# ============================================================================


_OIDC_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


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
            headers={**_OIDC_HEADERS, "Content-Security-Policy": "default-src 'none'"},
        )
        set_session_cookie(response, result.session, result.lifetime_minutes * 60)
    else:
        response = RedirectResponse(result.redirect, status_code=302, headers=_OIDC_HEADERS)
    apply_oidc_cookie_operations(response, result.cookies)
    return response


@app.post("/api/login")
async def login(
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
    except (HTTPException, config_module.ConfigInvalid):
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
async def logout(response: Response, _same_origin: None = Depends(require_same_origin)):
    """Clear the auth cookie. No session required, but only from ASM's own pages (no logout CSRF)."""
    clear_session_cookie(response)
    return {"ok": True}


@app.get("/api/me")
async def get_current_user_info(current_user: Dict[str, Any] = Depends(get_current_user)):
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
async def get_app_info():
    """Get application information (public endpoint)"""
    return {
        "auth": access_service.oidc_runtime(load_config(), public=True),
        # Lets the sign-in page explain a dropped Secure cookie on plain HTTP.
        "cookie_secure": cookies_secure(),
        "app_name": APP_NAME,
        "app_description": APP_DESCRIPTION,
        "app_version": APP_VERSION,
    }


@app.get("/api/admin/users")
async def list_users(current_user: Dict[str, Any] = Depends(get_current_admin_user)):
    """List all users (admin only)"""
    # Always reload config to get latest roles
    config = load_config(force_reload=True)
    available_roles = [role.get("name") for role in config.get("roles", [])]
    # Returns user list including id field (used by admin token creation)
    user_list = get_users_for_admin()
    names = set(available_roles)
    for user in user_list:
        user["managed_by_sso"] = access_service.managed_by_sso(user)
        user.pop("mapping_mode_applied", None)
        stored = user["allowed_roles"]
        user["allowed_roles"] = users_module.effective_allowed_roles(stored, names)
        user["missing_roles"] = [name for name in stored if name not in names]
    return {"users": user_list, "available_roles": available_roles}


def _validate_role_grants(roles: list[str]) -> None:
    """Validate requested grants while the caller holds role_grants_lock."""
    names = {r["name"] for r in load_config(force_reload=True).get("roles", []) if r.get("name")}
    unknown = list(dict.fromkeys(name for name in roles if name not in names))
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown role(s): {', '.join(unknown)}. Create the role first or remove it from the list.",
        )


@app.post("/api/admin/users")
async def create_user(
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
    if get_user_by_username(username):
        raise HTTPException(status_code=400, detail="User already exists")
    _enforce_password_policy(password)

    # Hash password
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        password = password_bytes[:72].decode("utf-8", errors="ignore")

    # Hash password using auth module
    hashed_password = hash_password(password)

    # Parse allowed roles
    roles_list = [r.strip() for r in allowed_roles.split(",") if r.strip()] if allowed_roles else []

    with users_module.role_grants_lock:
        _validate_role_grants(roles_list)
        try:
            users_module.create_user(
                username,
                hashed_password,
                is_admin=is_admin,
                allowed_roles=roles_list,
                must_change_password=must_change_password,
                password_set_via=PASSWORD_SET_VIA_UI,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="User already exists") from exc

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
async def update_user_password(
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

    try:
        access_service.update_account(
            current_user,
            username,
            {
                "password_hash": hashed_password,
                "must_change_password": payload.must_change_password,
                "password_set_via": PASSWORD_SET_VIA_UI,
            },
        )
    except access_service.AccessDenied as error:
        raise _account_error(error) from None

    return AdminResetPasswordResponse(message=f"Password updated successfully for user {username}")


class ChangePasswordRequest(BaseModel):
    """Body for self-service password change at PUT /api/me/password."""

    current_password: str = Field(..., min_length=1, description="The user's current password")
    new_password: str = Field(..., min_length=1, description="The new password to set")


class CreateTokenRequest(BaseModel):
    """Body for POST /api/me/tokens — create an API token for the current user."""

    name: str = Field(..., min_length=1, max_length=100)
    is_read_only: bool = True
    max_read_bytes: int = Field(
        default=access_service.DEFAULT_TOKEN_READ_BYTES, ge=1, le=access_service.MAX_READ_BYTES_CEILING
    )


class AdminCreateTokenRequest(CreateTokenRequest):
    """Body for POST /api/admin/tokens — admin creates a token on behalf of a user."""

    user_id: int = Field(..., gt=0)


class UpdateTokenRequest(BaseModel):
    """Body for PUT /api/me/tokens/{id} and PUT /api/admin/tokens/{id}.

    All fields optional — the service rejects empty bodies with 400
    'no fields to update' and out-of-range max_read_bytes with 400
    'max_read_bytes out of range'. Range bounds intentionally NOT enforced at
    the Pydantic layer so the contract is a single 400 error from the service,
    not a 422 from validation.
    """

    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    is_read_only: Optional[bool] = None
    max_read_bytes: Optional[int] = None


@app.put("/api/me/password")
async def change_my_password(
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


def _effective_allowed_roles(current_user: Dict[str, Any]) -> list[str]:
    """Same admin-vs-user role resolution used by GET /api/me.

    Admins see every configured role; regular users see only their assigned
    `allowed_roles`. Extracted so the PUT endpoint validates against the same
    set the GET endpoint reports.
    """
    return access_service.allowed_roles(current_user, load_config())


@app.put("/api/me/default-role", response_model=UpdateDefaultRoleResponse)
async def update_my_default_role(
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

    try:
        validate_default_role_choice(payload.role, _effective_allowed_roles(current_user))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        users_update_user_role(current_user["username"], default_role=payload.role)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return UpdateDefaultRoleResponse(default_role=payload.role)


# ---------------------------------------------------------------------------
# Token CRUD helpers
# ---------------------------------------------------------------------------

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from another_s3_manager import api_tokens as token_svc
from another_s3_manager.models import User as UserModel


def _get_user_id_by_username(username: str) -> int:
    """Return the DB primary-key id for the given username.

    Raises HTTPException 404 if the user is not found.
    """
    from another_s3_manager.database import session_scope

    with session_scope() as session:
        row = session.execute(select(UserModel).where(UserModel.username == username)).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="User not found")
        return row.id


def _serialize_token(t, owner_username: Optional[str] = None) -> dict:
    """Serialize an ApiToken ORM row to a plain dict (no token_hash, no plaintext)."""

    # SQLite drops tzinfo on storage even though our DateTime columns declare
    # timezone=True; values come back naive. Since we always *write* UTC
    # (api_tokens._utcnow → datetime.now(UTC)), force a 'Z' suffix on the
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
async def get_my_tokens(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List active API tokens for the authenticated user.

    Returns tokens, used count, and per-user limit. Never returns token_plaintext.
    """
    user_id = _get_user_id_by_username(current_user["username"])
    tokens = token_svc.list_tokens_for_user(user_id, include_revoked=False)
    used = token_svc.count_active_tokens_for_user(user_id)
    return {
        "tokens": [_serialize_token(t) for t in tokens],
        "used": used,
        "limit": token_svc.PER_USER_TOKEN_LIMIT,
    }


@app.post("/api/me/tokens")
async def create_my_token(
    payload: CreateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Create a new API token for the authenticated user.

    Returns token metadata + token_plaintext exactly once. Store it immediately —
    it cannot be retrieved again.
    """
    user_id = _get_user_id_by_username(current_user["username"])
    try:
        token, plaintext = token_svc.create_token(user_id, payload.name, payload.is_read_only, payload.max_read_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except IntegrityError:
        raise HTTPException(status_code=409, detail=f"Token name '{payload.name}' already exists")
    return {**_serialize_token(token), "token_plaintext": plaintext}


@app.delete("/api/me/tokens/{token_id}")
async def delete_my_token(
    token_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Revoke one of the authenticated user's own tokens.

    Returns 403 if the token belongs to another user, 404 if not found.
    """
    user_id = _get_user_id_by_username(current_user["username"])
    try:
        token_svc.revoke_token(token_id, by_user_id=user_id, by_is_admin=False)
    except PermissionError:
        raise HTTPException(status_code=403, detail="You can only revoke your own tokens")
    except ValueError:
        raise HTTPException(status_code=404, detail="Token not found")
    return {"ok": True}


@app.put("/api/me/tokens/{token_id}")
async def update_my_token(
    token_id: int,
    payload: UpdateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Update editable metadata (name, is_read_only, max_read_bytes) on the user's own token.

    Returns 400 on empty body or out-of-range max_read_bytes, 403 for non-owner,
    404 for missing or revoked tokens, 409 on name collision.
    """
    user_id = _get_user_id_by_username(current_user["username"])
    try:
        updated = token_svc.update_token(
            token_id=token_id,
            by_user_id=user_id,
            by_is_admin=False,
            name=payload.name,
            is_read_only=payload.is_read_only,
            max_read_bytes=payload.max_read_bytes,
        )
    except PermissionError:
        raise HTTPException(status_code=403, detail="You can only update your own tokens")
    except IntegrityError:
        raise HTTPException(status_code=409, detail=f"Token name '{payload.name}' already exists")
    except ValueError as exc:
        msg = str(exc)
        if "no fields to update" in msg or "out of range" in msg:
            raise HTTPException(status_code=400, detail=msg)
        # "not found" or "is revoked" -> 404 (revoked tokens are treated as gone)
        raise HTTPException(status_code=404, detail=msg)
    return _serialize_token(updated)


# ---------------------------------------------------------------------------
# /api/admin/tokens  (admin-only)
# ---------------------------------------------------------------------------


@app.get("/api/admin/tokens")
async def admin_list_tokens(current_user: Dict[str, Any] = Depends(get_current_user)):
    """List all active API tokens across all users (admin only).

    Each entry includes owner_username for display in the admin panel.
    """
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")
    rows = token_svc.list_all_tokens(include_revoked=False)
    return {"tokens": [_serialize_token(t, owner_username=u.username) for t, u in rows]}


@app.post("/api/admin/tokens")
async def admin_create_token(
    payload: AdminCreateTokenRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Create an API token on behalf of any user (admin only).

    Requires user_id (not username) in the request body; the caller (SPA)
    must resolve username→id from the users list before calling this endpoint.
    """
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")
    # Validate that the target user exists before attempting to create the token.
    # Without this check, a bogus user_id triggers an FK IntegrityError which
    # the except-block below would incorrectly map to 409 "Token name already exists".
    from another_s3_manager.database import session_scope

    with session_scope() as _session:
        user_exists = _session.execute(select(UserModel.id).where(UserModel.id == payload.user_id)).scalar_one_or_none()
    if user_exists is None:
        raise HTTPException(status_code=404, detail=f"User with id {payload.user_id} not found")
    try:
        token, plaintext = token_svc.create_token(
            payload.user_id, payload.name, payload.is_read_only, payload.max_read_bytes
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except IntegrityError:
        raise HTTPException(status_code=409, detail=f"Token name '{payload.name}' already exists for this user")
    return {**_serialize_token(token), "token_plaintext": plaintext}


@app.delete("/api/admin/tokens/{token_id}")
async def admin_delete_token(
    token_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Revoke any token regardless of owner (admin only)."""
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")
    try:
        # by_is_admin=True bypasses owner check; by_user_id is irrelevant when admin.
        token_svc.revoke_token(token_id, by_user_id=0, by_is_admin=True)
    except ValueError:
        raise HTTPException(status_code=404, detail="Token not found")
    return {"ok": True}


@app.put("/api/admin/tokens/{token_id}")
async def admin_update_token(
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
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")

    actor_user_id = _get_user_id_by_username(current_user["username"])
    try:
        updated = token_svc.update_token(
            token_id=token_id,
            by_user_id=actor_user_id,
            by_is_admin=True,
            name=payload.name,
            is_read_only=payload.is_read_only,
            max_read_bytes=payload.max_read_bytes,
        )
    except IntegrityError:
        raise HTTPException(status_code=409, detail=f"Token name '{payload.name}' already exists for this user")
    except ValueError as exc:
        msg = str(exc)
        if "no fields to update" in msg or "out of range" in msg:
            raise HTTPException(status_code=400, detail=msg)
        # "not found" or "is revoked" -> 404 (revoked tokens are treated as gone)
        raise HTTPException(status_code=404, detail=msg)

    # Mirror admin_list_tokens shape: include owner_username for the admin SPA.
    # owner_username is part of the admin response contract — we 404 explicitly
    # if the user vanished between update and lookup (extremely rare given FK
    # CASCADE + single-worker SQLite, but the alternative — silently omitting
    # the key from the JSON — would mislead the SPA cache patch logic).
    from another_s3_manager.database import session_scope

    with session_scope() as session:
        owner_username = session.execute(
            select(UserModel.username).where(UserModel.id == updated.user_id)
        ).scalar_one_or_none()
    if owner_username is None:
        raise HTTPException(
            status_code=404,
            detail=f"Owner of token {token_id} no longer exists",
        )
    return _serialize_token(updated, owner_username=owner_username)


@app.put("/api/admin/users/{username}")
async def update_user(
    request: Request,
    username: str,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Update user permissions (admin only).

    Reads multipart form fields manually via request.form() instead of
    `is_admin: Optional[str] = Form(None)` because FastAPI coerces an
    EMPTY field value to None, making it impossible to distinguish
    "field omitted" from "field present but empty" — which broke
    "clear all roles for a user" (the empty string fell through the
    `if allowed_roles is not None` guard and the row never updated).
    """
    form = await request.form()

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
    if update_kwargs:
        with users_module.role_grants_lock:
            if "allowed_roles" in update_kwargs:
                _validate_role_grants(update_kwargs["allowed_roles"])
            try:
                access_service.update_account(current_user, username, update_kwargs)
            except access_service.AccessDenied as error:
                raise _account_error(error) from None

    return {"message": f"User {username} updated successfully"}


@app.put("/api/user/theme")
async def update_user_theme(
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
async def delete_user(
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
async def list_bans(current_user: Dict[str, Any] = Depends(get_current_admin_user)):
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
async def unban_user(
    request: Request,
    username: str,
    current_user: Dict[str, Any] = Depends(get_current_admin_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Unban a user (admin only)"""
    bans = load_bans()
    if username in bans:
        del bans[username]
        save_bans(bans)
        # Login attempts are managed in auth module, no need to reset here
        return {"message": f"User {username} unbanned successfully"}
    else:
        raise HTTPException(status_code=404, detail="User is not banned")


@app.get("/api/config")
async def get_config(
    force_reload: bool = Query(False, description="Force reload from file"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Get current configuration (filtered by user permissions)."""
    config = load_config(force_reload=force_reload)

    # Check if deletion is disabled (from environment variable or config)
    disable_deletion = config_module.is_deletion_disabled(config)

    # Get enable_lazy_loading from config file, fallback to environment variable, then default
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
        elif config_module.sse_key_from_env(role):
            # Response-only: the SSE-C key is in the environment, so the Roles form locks
            # the connection fields (the save rule refuses changing them anyway).
            sanitized["sse_key_from_env"] = True
        # Keep access_key_id, role_arn and profile_name as they're not sensitive
        return sanitized

    # If user is admin, return config but without credentials
    if current_user.get("is_admin", False):
        from another_s3_manager.config import is_config_writable
        from another_s3_manager.constants import get_data_dir

        # default_role removed from config in Phase 6a-4 (now per-user via /api/me).
        # effective_role falls back to the first configured role for the vanilla UI;
        # React UI reads per-user default_role from /api/me instead.
        roles_list = config.get("roles", [])
        effective_role = roles_list[0].get("name", "") if roles_list else ""

        safe_config = {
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
            "is_read_only": not is_config_writable(),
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
async def export_config(current_user: Dict[str, Any] = Depends(get_current_user)):
    """Export full configuration as JSON (admin only)"""
    if not current_user.get("is_admin", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required to export configuration"
        )

    # File roles only: environment roles (and their secrets) never land in a downloaded file.
    config = config_module.file_config()

    # Return as JSON response with download headers
    from fastapi.responses import Response

    json_str = json.dumps(config, indent=2, ensure_ascii=False)
    return Response(
        content=json_str,
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=config.json"},
    )


@app.post("/api/config")
async def update_config(
    request: Request,
    config: Dict[str, Any] = Body(...),
    current_user: Dict[str, Any] = Depends(get_current_user),
    csrf_verified: bool = Depends(verify_csrf_token),
):
    """Update configuration (admin only)"""
    # Only admins can update config
    if not current_user.get("is_admin", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required to update configuration"
        )

    # Check if config is read-only
    from another_s3_manager.config import is_config_writable

    if not is_config_writable():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The application does not have write access to the configuration file (e.g., mounted as read-only from Kubernetes ConfigMap). Configuration management must be handled externally.",
        )

    with users_module.role_grants_lock:
        try:
            # Validate config structure
            if "roles" not in config:
                raise HTTPException(status_code=400, detail="Invalid config structure: 'roles' is required")

            old_config = load_config(force_reload=True)
            old_names = {r["name"] for r in old_config.get("roles", []) if r.get("name")}
            new_names = []
            for role in config["roles"]:
                name = role.get("name")
                if not isinstance(name, str):
                    raise HTTPException(status_code=400, detail=f"Invalid role name: {name!r}")
                if name not in old_names and not is_valid_new_role_name(name):
                    raise HTTPException(status_code=400, detail=f"Invalid role name: {name!r}")
                if name not in old_names and name in new_names:
                    raise HTTPException(status_code=400, detail=f"Duplicate role name: {name!r}")
                new_names.append(name)
            try:
                config = config_module.merge_and_validate_update(config, old_config)
            except ValueError as error:
                raise HTTPException(422, detail=str(error)) from None
            added, removed = config_module.role_name_changes(new_names, old_config)

            # Handle enable_lazy_loading - if provided, validate and use it; otherwise preserve existing or use env var/default
            if "enable_lazy_loading" in config:
                # Validate enable_lazy_loading (must be boolean)
                if not isinstance(config["enable_lazy_loading"], bool):
                    raise HTTPException(status_code=400, detail="enable_lazy_loading must be a boolean")
            else:
                # Preserve enable_lazy_loading from current config if exists, otherwise use env var or default
                current_config = old_config
                if "enable_lazy_loading" in current_config:
                    config["enable_lazy_loading"] = current_config["enable_lazy_loading"]
                else:
                    # Use env var or default if not in config
                    config["enable_lazy_loading"] = os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true"

            # Handle max_file_size - if provided, validate and use it; otherwise preserve existing or use env var/default
            if "max_file_size" in config:
                # Validate max_file_size
                try:
                    max_file_size_val = int(config["max_file_size"])
                    if max_file_size_val < 1024:  # At least 1KB
                        raise HTTPException(status_code=400, detail="max_file_size must be at least 1024 bytes (1KB)")
                except (ValueError, TypeError):
                    raise HTTPException(status_code=400, detail="max_file_size must be a valid integer")
            else:
                # Preserve max_file_size from current config if exists, otherwise use env var or default
                current_config = old_config
                if "max_file_size" in current_config:
                    config["max_file_size"] = current_config["max_file_size"]
                else:
                    # Use env var or default if not in config
                    config["max_file_size"] = resolve_max_file_size({})

            try:
                if "move_max_objects" in config:
                    config["move_max_objects"] = config_module.resolve_move_max_objects(config)
                else:
                    config["move_max_objects"] = config_module.resolve_move_max_objects(old_config)
            except ValueError:
                raise HTTPException(400, detail="move_max_objects must be a positive integer") from None

            # Handle max_client_load - if provided, validate and use it; otherwise preserve existing or use env var/default
            if "max_client_load" in config:
                # Validate max_client_load (1..200000, matching the s3_client clamp)
                try:
                    max_client_load_val = int(config["max_client_load"])
                    if max_client_load_val < 1 or max_client_load_val > 200000:
                        raise HTTPException(
                            status_code=400,
                            detail="max_client_load must be between 1 and 200000",
                        )
                    config["max_client_load"] = max_client_load_val
                except (ValueError, TypeError):
                    raise HTTPException(status_code=400, detail="max_client_load must be a valid integer")
            else:
                # Preserve max_client_load from current config if exists, otherwise use env var or default
                current_config = old_config
                if "max_client_load" in current_config:
                    config["max_client_load"] = current_config["max_client_load"]
                else:
                    # Use env var or default if not in config
                    config["max_client_load"] = config_module.resolve_max_client_load({})

            # Handle presigned URL TTLs — validate when provided, preserve when omitted.
            _current_for_ttl = old_config

            def _validate_ttl_field(field_name: str) -> None:
                if field_name in config:
                    try:
                        val = int(config[field_name])
                    except (ValueError, TypeError):
                        raise HTTPException(status_code=400, detail=f"{field_name} must be a valid integer")
                    if val < storage.PRESIGNED_URL_MIN_TTL or val > PRESIGNED_URL_HARD_CEILING:
                        raise HTTPException(
                            status_code=400,
                            detail=(
                                f"{field_name} must be between {storage.PRESIGNED_URL_MIN_TTL} "
                                f"and {PRESIGNED_URL_HARD_CEILING} seconds"
                            ),
                        )
                    config[field_name] = val
                else:
                    preserved = _current_for_ttl.get(field_name)
                    if preserved is not None:
                        config[field_name] = preserved

            _validate_ttl_field("presigned_url_default_ttl")
            _validate_ttl_field("presigned_url_max_ttl")

            # Cross-field invariant: default cannot exceed max (when both are known).
            _eff_default = config.get("presigned_url_default_ttl")
            _eff_max = config.get("presigned_url_max_ttl")
            if _eff_default is not None and _eff_max is not None and int(_eff_default) > int(_eff_max):
                raise HTTPException(
                    status_code=400,
                    detail="presigned_url_default_ttl cannot exceed presigned_url_max_ttl",
                )

            # Extension lists — validate (list of strings) when provided, preserve
            # when omitted. Two independent keys since the 1.0.3 split:
            #   preview_text_extensions → text-preview in the UI
            #   upload_inline_extensions → Content-Disposition: inline on upload
            current_config = old_config
            for ext_field in ("preview_text_extensions", "upload_inline_extensions"):
                if ext_field in config:
                    if not isinstance(config[ext_field], list):
                        raise HTTPException(status_code=400, detail=f"{ext_field} must be a list")
                    for ext in config[ext_field]:
                        if not isinstance(ext, str):
                            raise HTTPException(status_code=400, detail=f"{ext_field} must contain only strings")
                    # Normalize: strip leading dots, lowercase, drop blanks.
                    config[ext_field] = [ext.lstrip(".").lower() for ext in config[ext_field] if ext.strip()]
                elif ext_field in current_config:
                    config[ext_field] = current_config[ext_field]
                else:
                    config[ext_field] = []

            # Password policy fields: validate range when provided, preserve when omitted.
            for field in (
                "password_min_length",
                "password_min_uppercase",
                "password_min_lowercase",
                "password_min_digits",
                "password_min_special",
            ):
                if field in config:
                    try:
                        val = int(config[field])
                    except (ValueError, TypeError):
                        raise HTTPException(status_code=400, detail=f"{field} must be an integer")
                    if val < 0 or val > 50:
                        raise HTTPException(status_code=400, detail=f"{field} must be between 0 and 50")
                    config[field] = val
                else:
                    preserved = old_config.get(field)
                    if preserved is not None:
                        config[field] = preserved

            # MCP server fields (Phase 5): validate types/ranges when provided, preserve when omitted.
            if "mcp_enabled" in config and not isinstance(config["mcp_enabled"], bool):
                raise HTTPException(status_code=422, detail="mcp_enabled must be boolean")
            if "mcp_disable_writes" in config and not isinstance(config["mcp_disable_writes"], bool):
                raise HTTPException(status_code=422, detail="mcp_disable_writes must be boolean")
            if "mcp_text_extensions" in config:
                ext = config["mcp_text_extensions"]
                if not isinstance(ext, list) or not all(isinstance(e, str) for e in ext):
                    raise HTTPException(status_code=422, detail="mcp_text_extensions must be list of strings")
            if "mcp_global_max_read_bytes" in config:
                v = config["mcp_global_max_read_bytes"]
                # Explicitly reject booleans (bool is a subclass of int in Python)
                if isinstance(v, bool) or not isinstance(v, int) or not access_service.read_cap_in_range(v):
                    raise HTTPException(status_code=422, detail="mcp_global_max_read_bytes must be 1..10485760")
            # MCP big-bucket ergonomics keys (2026-07-12): positive ints within UI
            # bounds. POST rejects garbage; the READ path additionally clamps
            # (floor 1 for the list keys, floor 1000 for the summary walk) so a
            # hand-edited config file cannot brick the tools.
            for int_field, lo, hi in (
                # Lower bound 1_000 matches the runtime floor
                # (s3_client._MIN_SUMMARY_MAX_KEYS) and the Settings NumberInput
                # min — a value accepted here that the walk silently re-floors
                # at call time would be a lie by the time it's echoed back.
                ("mcp_summary_max_keys", 1_000, 1_000_000),
                ("mcp_summary_prefix_scan_pages", 1, 200),
                ("mcp_list_page_size", 1, 10_000),
                ("mcp_list_max_page_size", 1, 10_000),
            ):
                if int_field in config:
                    v = config[int_field]
                    # Explicitly reject booleans (bool is a subclass of int in Python)
                    if isinstance(v, bool) or not isinstance(v, int) or v < lo or v > hi:
                        raise HTTPException(status_code=422, detail=f"{int_field} must be {lo}..{hi}")
            # Preserve MCP fields from current config when omitted in request
            _current_cfg = old_config
            for k in (
                "mcp_enabled",
                "mcp_disable_writes",
                "mcp_text_extensions",
                "mcp_global_max_read_bytes",
                "mcp_summary_max_keys",
                "mcp_summary_prefix_scan_pages",
                "mcp_list_page_size",
                "mcp_list_max_page_size",
            ):
                if k not in config:
                    config[k] = _current_cfg.get(k)

            # Validate roles and preserve existing secret_access_key if not provided
            current_config = old_config
            try:
                config_module.merge_role_security_fields(config.get("roles", []), current_config.get("roles", []))
            except ValueError as error:
                raise HTTPException(status_code=422, detail=str(error)) from None

            for role in config.get("roles", []):
                if "name" not in role or "type" not in role:
                    raise HTTPException(status_code=400, detail="Role must have 'name' and 'type'")

                role_type = role.get("type")
                if role_type == "assume_role" and "role_arn" not in role:
                    raise HTTPException(status_code=400, detail="assume_role type requires 'role_arn'")
                elif role_type == "credentials":
                    if "access_key_id" not in role:
                        raise HTTPException(status_code=400, detail="credentials type requires 'access_key_id'")

                    # Validate and clean access_key_id
                    access_key_id = role.get("access_key_id", "").strip()
                    if not access_key_id:
                        raise HTTPException(status_code=400, detail="access_key_id cannot be empty")

                    # Validate AWS format (should start with AKIA and be 20 characters)
                    import re

                    if not re.match(r"^AKIA[0-9A-Z]{16}$", access_key_id):
                        raise HTTPException(
                            status_code=400,
                            detail="Invalid access_key_id format. AWS access keys should start with AKIA and be 20 characters long",
                        )

                    role["access_key_id"] = access_key_id  # Save trimmed value

                elif role_type == "s3_compatible":
                    if "access_key_id" not in role:
                        raise HTTPException(status_code=400, detail="s3_compatible type requires 'access_key_id'")
                    if "endpoint_url" not in role:
                        raise HTTPException(status_code=400, detail="s3_compatible type requires 'endpoint_url'")

                    # Validate and clean access_key_id (no format validation for S3-compatible services)
                    access_key_id = role.get("access_key_id", "").strip()
                    if not access_key_id:
                        raise HTTPException(status_code=400, detail="access_key_id cannot be empty")

                    endpoint_url = role.get("endpoint_url", "").strip()
                    if not endpoint_url:
                        raise HTTPException(status_code=400, detail="endpoint_url cannot be empty")

                    role["access_key_id"] = access_key_id  # Save trimmed value
                    role["endpoint_url"] = endpoint_url  # Save trimmed value

                elif role_type == "profile":
                    if "profile_name" not in role:
                        raise HTTPException(status_code=400, detail="profile type requires 'profile_name'")

            # A blank or redacted secret keeps the stored one; a new role must send one.
            try:
                config_module.preserve_role_secrets(config.get("roles", []), current_config.get("roles", []))
            except ValueError as error:
                raise HTTPException(status_code=400, detail=str(error)) from None
            try:
                # The managed-role rule first: its answer ("edit config.json") is the actionable one.
                config_module.check_sse_managed_roles(config.get("roles", []), current_config.get("roles", []))
                config_module.check_roles_encryption(config.get("roles", []))
            except ValueError as error:
                raise HTTPException(status_code=422, detail=str(error)) from None

            if added:
                try:
                    users_module.prune_role_grants(added)
                except Exception as exc:
                    logger.exception("Failed to prune grants before role creation")
                    raise HTTPException(
                        status_code=500,
                        detail={"code": "INTERNAL", "message": "Failed to update config - see server logs"},
                    ) from exc
            save_config(config)
            if removed:
                try:
                    users_module.prune_role_grants(removed)
                except Exception:
                    logger.exception("Failed to prune grants after role removal")
            clear_s3_clients_cache()
            logger.info("S3 client cache cleared after config save")
            return {
                "message": "Configuration updated successfully",
                "removed_mapping_rules": list(getattr(config, "removed_mapping_rules", ())),
            }
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except HTTPException:
            raise
        except Exception as e:
            config_module.reraise_config_invalid(e)
            logger.exception("Unexpected error in update_config")
            raise HTTPException(
                status_code=500,
                detail={"code": "INTERNAL", "message": "Failed to update config — see server logs"},
            ) from e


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
            cfg = load_config()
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
        config = load_config(force_reload=False)
        max_file_size = resolve_max_file_size()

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

        # Check if file extension should have Content-Disposition: inline so it
        # opens in the browser (instead of downloading) when served via CDN /
        # presigned URL. Driven by upload_inline_extensions (split from the old
        # auto_inline_extensions in 1.0.3 — preview is a separate concern now).
        upload_inline_extensions = config.get("upload_inline_extensions", [])
        content_disposition: Optional[str] = None
        if upload_inline_extensions:
            # Get file extension from key (path)
            file_ext = Path(key).suffix.lstrip(".").lower()
            if file_ext in upload_inline_extensions:
                content_disposition = "inline"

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

    role = validate_role_access(role, current_user)
    if op != "get":
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported op: {op!r} (only 'get' is supported)",
        )

    # Resolve configured TTL bounds (config → env → default, clamped to ceiling).
    # Validate expires_in before bucket/path sanitization so callers get a clean
    # INVALID_EXPIRES_IN error even when bucket name shorthand is used in tests.
    config = load_config(force_reload=False)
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
        # generate_presigned_url itself is local crypto (no I/O) — but
        # get_s3_client() underneath can do a blocking STS assume_role call or
        # refresh expired credentials for assume_role/profile-typed roles, so
        # the whole (retrying) call is offloaded, same as every other S3 op.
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
    if granted_ttl > PRESIGNED_STS_WARNING_THRESHOLD and role_uses_temporary_credentials(validated_role):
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
        access_service.require_delete(None, load_config(force_reload=False))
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
_RESERVED_PREFIXES = ("api/", "mcp/")
_RESERVED_EXACT = {"api", "mcp", "metrics", "health"}


# Pre-Phase-7, bare /mcp worked via Starlette's redirect_slashes (307 to
# /mcp/). The GET catch-all below shadows that mechanism (full match beats
# the redirect fallback; for POST the catch-all's partial match turns into
# a 405). Existing agent configs point at /mcp without a trailing slash, so
# keep the redirect explicit. Methods = MCP streamable-HTTP verbs.
@app.api_route("/mcp", methods=["GET", "POST", "DELETE"], include_in_schema=False)
async def mcp_no_slash_redirect():
    return RedirectResponse(url="/mcp/", status_code=307)


@app.get("/", response_class=HTMLResponse)
async def serve_spa_root():
    """Bare / → index.html."""
    return await serve_spa("")


@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    """SPA-aware static handler (see block comment above)."""
    import mimetypes

    from fastapi import Response

    if full_path in _RESERVED_EXACT or full_path.startswith(_RESERVED_PREFIXES):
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
    return HTMLResponse(content=html, headers=_OIDC_HEADERS if full_path == "login" else None)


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
    port = int(os.getenv("PORT", "8080"))
    log_level = str(os.getenv("LOG_LEVEL", "info")).lower()
    host = str(os.getenv("UVICORN_HOST", "0.0.0.0"))
    uvicorn.run(app, host=host, port=port, log_level=log_level)


if __name__ == "__main__":  # pragma: no cover
    serve()
