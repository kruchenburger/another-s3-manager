"""MCP server for another-s3-manager.

Mounted as a FastAPI sub-app at /mcp via Streamable HTTP transport.
All S3 work goes through storage_service.py (the Storage application service).
"""

import base64
import binascii
import json
import logging
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

import another_s3_manager.config as _config_module
from another_s3_manager import access as access_service
from another_s3_manager import storage as _storage
from another_s3_manager import storage_service as _storage_service
from another_s3_manager.access import AccessDenied
from another_s3_manager.errors import (
    CredentialsExpiredError,
    MoveError,
    PartialDeleteError,
    RoleNotFoundError,
    S3AccessDeniedError,
    S3ConfigError,
    S3NetworkError,
    S3NotFoundError,
    S3OperationError,
)
from another_s3_manager.metrics import (
    mcp_auth_failures_total,
    mcp_bytes_read_total,
    mcp_reads_refused_total,
    mcp_tool_calls_total,
    mcp_tool_duration_seconds,
    mcp_writes_denied_total,
    upload_rejected_total,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# HTTP request context propagation
# ---------------------------------------------------------------------------

# Starlette Request captured from the ASGI scope, used by tool bodies to read
# the Authorization header. Set per-request by _RequestCaptureMiddleware.
_current_request: ContextVar[Request | None] = ContextVar("mcp_request", default=None)


class _RequestCaptureMiddleware:
    """ASGI middleware that captures the Starlette Request into a ContextVar.

    This lets MCP tool bodies access HTTP headers (e.g. the Bearer token)
    even though FastMCP does not expose the HTTP request through its Context.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            request = Request(scope, receive)
            token = _current_request.set(request)
            try:
                await self.app(scope, receive, send)
            finally:
                _current_request.reset(token)
        else:
            await self.app(scope, receive, send)


def _get_current_request() -> Request:
    """Return the current HTTP request from the contextvar.

    Raises McpError if called outside an HTTP request context.
    """
    req = _current_request.get()
    if req is None:
        raise McpError("INTERNAL_ERROR", "No HTTP request context available")
    return req


# ---------------------------------------------------------------------------
# McpError
# ---------------------------------------------------------------------------


@dataclass
class McpError(Exception):
    code: str
    message: str
    details: dict = field(default_factory=dict)

    def __str__(self) -> str:
        """Render the error the way the agent actually receives it.

        FastMCP (mcp/server/fastmcp/tools/base.py, Tool.run) catches every
        exception raised from a tool body and wraps `str(e)` as an
        `isError: true` text result — `details` never reaches the client any
        other way. This used to mean useful, already-computed context (e.g.
        ROLE_NOT_ALLOWED's `allowed_roles`, or the `hint` pointing at
        presigned_url on BINARY_CONTENT/FILE_TOO_LARGE) was silently thrown
        away: the agent was told "no" and never told what "yes" looks like.

        Fold in only details that are both actionable (tell the agent what to
        do next) and safe (information the caller is already entitled to —
        `allowed_roles` is the caller's OWN role list, `hint` is static
        guidance text naming another tool). Everything else in `details`
        stays out of the message; it's either redundant with `message`
        already or not meant to leave the process. The "{code}: " prefix is
        always kept first so the machine-readable code stays trivially
        parseable out of the string.
        """
        suffix = []
        if "allowed_roles" in self.details:
            roles = self.details["allowed_roles"]
            roles_text = ", ".join(roles) if roles else "(none)"
            suffix.append(f"Roles you may use: {roles_text}.")
        hint = self.details.get("hint")
        if hint:
            suffix.append(str(hint))

        if not suffix:
            # Nothing to fold — leave the string byte-identical to the plain form.
            return f"{self.code}: {self.message}"

        # Terminate the message, or the sentences run together: "...not found in
        # configuration Roles you may use: ...". Only the message needs it; the
        # suffix parts already end in punctuation.
        message = self.message if self.message.rstrip().endswith((".", "!", "?", ":")) else f"{self.message}."
        return " ".join([f"{self.code}: {message}", *suffix])


# Storage path refusals → MCP codes (the one MCP mapping table for InvalidPath). The message is the
# same text the web routes answer with.
_INVALID_PATH_CODES = {
    "PATH_TRAVERSAL": "INVALID_PATH",
    "PATH_INVALID_CHARS": "INVALID_PATH",
    "FOLDER_KEY": "INVALID_PATH",
    "KEY_TOO_LONG": "KEY_TOO_LONG",
    "ROOT_PATH": "ROOT_PATH",
}
# Folder-scoped tools: "" is the bucket root, so a leading "/" gets a pointer to it.
_FOLDER_TOOLS = frozenset({"list_files", "bucket_summary"})


def _checked_path(rule, raw: str, tool: str, **options) -> str:
    """Apply a Storage path rule with the web's strict mode; a refusal becomes a clear McpError."""
    try:
        return rule(raw, mode="strict", **options)
    except _storage.InvalidPath as error:
        message = str(error)
        if error.code == "FOLDER_KEY":
            message = (
                'Invalid path: folder keys (ending in "/") are not supported here; '
                "use list_files to browse a folder or delete_file to delete one"
            )
        elif tool in _FOLDER_TOOLS and error.code == "PATH_TRAVERSAL" and raw.strip().startswith("/"):
            message = (
                'Invalid path: a leading "/" is not allowed; paths are relative to the bucket root, '
                'use "" for the root itself'
            )
        # An unknown code (a newer Storage rule) still reaches the agent as a clear INVALID_PATH.
        raise McpError(_INVALID_PATH_CODES.get(error.code, "INVALID_PATH"), message, {"tool": tool}) from None


def _checked_object_key(raw: str, tool: str) -> str:
    """An exact object key for an object tool: a trailing "/" (a folder) is refused, never stripped."""
    return _checked_path(_storage.object_key, raw, tool, allow_folder_key=False)


def _file_too_large(error: _storage.ReadTooLarge) -> McpError:
    """read_file's FILE_TOO_LARGE for a Storage read-cap refusal, from the HEAD or from the read itself."""
    mcp_reads_refused_total.labels(tool="read_file", reason="file_too_large").inc()
    return McpError(
        "FILE_TOO_LARGE",
        f"File size {error.size} exceeds limit {error.limit}",
        {
            "size": error.size,
            "max_read_bytes": error.limit,
            "hint": (
                "Use the presigned_url tool for a download link instead, "
                "or request a token with a higher max_read_bytes."
            ),
        },
    )


def _unexpected_tool_error(tool: str, error: Exception) -> McpError:
    """Translate a tool's catch-all once: an invalid config is CONFIG_INVALID, anything else INTERNAL_ERROR."""
    if isinstance(error, _config_module.ConfigInvalid):
        logger.warning("mcp.%s.config_invalid", tool)
        return McpError("CONFIG_INVALID", error.public_message())
    logger.exception("mcp.%s.error", tool)
    return McpError("INTERNAL_ERROR", "Internal server error")


# ---------------------------------------------------------------------------
# Write-gate
# ---------------------------------------------------------------------------

# Tools that perform write operations — used by assert_write_allowed.
WRITE_TOOLS = {"upload_file", "delete_file", "copy_object"}


_MCP_ACCESS_ERRORS = {
    "gate": {
        "DELETION_DISABLED": ("DELETION_DISABLED", "Deletion is disabled in server config", "deletion_disabled"),
        "DELETION_DISABLED_FOR_ROLE": ("DELETION_DISABLED_FOR_ROLE", None, "role_deletion_disabled"),
        "writes_disabled": ("READ_ONLY_SERVER", "Server config disables MCP writes", "writes_disabled"),
        "read_only_token": ("READ_ONLY_TOKEN", "This token is read-only", "read_only_token"),
        "deletion_disabled": ("DELETION_DISABLED", "Deletion is disabled in server config", "deletion_disabled"),
        **{
            code: ("INVALID_TOKEN", "Invalid or revoked token", None) for code in access_service.CURRENT_ACCOUNT_DENIALS
        },
        # An account deleted after authentication answers like a revoked token here too.
        "user_not_found": ("INVALID_TOKEN", "Invalid or revoked token", None),
        "bucket_not_allowed": ("BUCKET_NOT_ALLOWED", None, None),
        "role_required": ("ROLE_NOT_ALLOWED", None, None),
        "role_not_allowed": ("ROLE_NOT_ALLOWED", None, None),
        "role_not_found": ("ROLE_NOT_ALLOWED", None, None),
    },
    "authentication": {
        "malformed_bearer": ("INVALID_TOKEN", "Missing or malformed Bearer token", "malformed"),
        "wrong_token_prefix": ("INVALID_TOKEN", "Token does not start with as3m_", "malformed"),
        "invalid_token": ("INVALID_TOKEN", "Invalid or revoked token", "invalid_token"),
        "orphan_token": ("INVALID_TOKEN", "Token's user no longer exists", "invalid_token"),
        "user_not_found": ("INVALID_TOKEN", "Invalid or revoked token", "invalid_token"),
        # An admin set the password and the owner has not changed it yet: tokens wait (C-07).
        access_service.PASSWORD_CHANGE_REQUIRED: (
            "PASSWORD_CHANGE_REQUIRED",
            "Change the account password in the web UI before using MCP tokens",
            "invalid_token",
        ),
    },
}
for _code in access_service.CURRENT_ACCOUNT_DENIALS:
    _MCP_ACCESS_ERRORS["authentication"][_code] = (*_MCP_ACCESS_ERRORS["gate"][_code][:2], "invalid_token")


def _access_error(error: AccessDenied, tool: str, *, context: str = "gate") -> McpError:
    """Translate Access once, preserving each adapter call site's public contract."""
    code, message, reason = _MCP_ACCESS_ERRORS["gate"].get(error.code, (error.code, None, None))
    message = error.message if message is None else message
    if reason is not None:
        mcp_writes_denied_total.labels(tool=tool, reason=reason).inc()
    if code == "DELETION_DISABLED_FOR_ROLE":
        message = error.message
    details = {"tool": tool} if context == "gate" else {}
    if context == "move" and reason is not None:
        details = {"tool": tool}
        if code != "DELETION_DISABLED_FOR_ROLE":
            message = "Deletion is disabled in server config (delete_source requires it)"
    if context == "delete" and reason is not None and "count" in error.details:
        details["count"] = error.details["count"]
        message = f"{message}. {details['count']} object(s) were deleted before the change."
    if context == "copied":
        if code == "BUCKET_NOT_ALLOWED":
            message = "Access to the bucket is no longer allowed."
        elif code == "ROLE_NOT_ALLOWED":
            message = "Access to the role is no longer allowed."
        # Keep the established partial-success text for deletion-policy denials.
        message = "Copied, source kept" + (
            "" if code in {"DELETION_DISABLED", "DELETION_DISABLED_FOR_ROLE"} else f". {message}"
        )
    return McpError(code, message, details)


def _grant_denial_code(error: Exception) -> str:
    """BUCKET_NOT_ALLOWED or ROLE_NOT_ALLOWED from Access's structured code, never from message text.

    Only Access's ``bucket_not_allowed`` is a bucket refusal; every other role-grant failure
    (``role_not_allowed``, ``role_required``, ``role_not_found``, ``RoleNotFoundError``) is a
    role refusal, whatever the role or bucket happens to be called.
    """
    if isinstance(error, AccessDenied) and error.code == "bucket_not_allowed":
        return "BUCKET_NOT_ALLOWED"
    return "ROLE_NOT_ALLOWED"


_STORAGE_ERROR_MAPPINGS = {
    MoveError: lambda error: McpError(
        error.code,
        str(error)
        + (f" {error.objects} object(s) were deleted before the change." if error.objects is not None else ""),
        {"http_status": error.http_status, **({"count": error.objects} if error.objects is not None else {})},
    ),
    S3AccessDeniedError: lambda error: McpError("S3_ACCESS_DENIED", str(error), {"boto_code": error.code}),
    S3NotFoundError: lambda error: McpError("S3_NOT_FOUND", str(error), {"boto_code": error.code}),
    CredentialsExpiredError: lambda error: McpError("CREDENTIALS_EXPIRED", str(error), {"boto_code": error.code}),
    S3ConfigError: lambda error: McpError("S3_CONFIG_ERROR", str(error), {"boto_code": error.code}),
    S3NetworkError: lambda error: McpError("S3_NETWORK_ERROR", str(error), {"boto_code": error.code}),
    PartialDeleteError: lambda error: McpError(
        error.code, str(error), {"deleted": error.deleted_count, "failed_count": len(error.failed)}
    ),
    S3OperationError: lambda error: McpError("S3_OPERATION_ERROR", str(error), {"boto_code": error.code}),
}


def _storage_error_to_mcp(error: S3OperationError) -> McpError:
    for error_type, mapper in _STORAGE_ERROR_MAPPINGS.items():
        if isinstance(error, error_type):
            return mapper(error)
    raise TypeError("Expected a Storage error")


def assert_write_allowed(token: Any, tool_name: str, config: dict, role: str | None = None) -> None:
    """Raise McpError if the given token/config combination disallows a write tool.

    Decision order (most authoritative first):
    1. Server-wide write disable (mcp_disable_writes in config).
    2. Per-token read-only flag.
    3. delete_file requires the instance and role deletion permissions.
    """
    try:
        access_service.require_write(token.is_read_only, tool_name, config)
        if tool_name == "delete_file":
            access_service.require_delete(role, config)
    except AccessDenied as error:
        raise _access_error(error, tool_name) from None


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


async def authenticate_mcp_request(request: Any) -> tuple[Any, dict]:
    """Authenticate inside each tool and preserve its legacy MCP answer."""
    try:
        result = access_service.authenticate_bearer(
            request.headers.get("authorization", ""), _config_module.load_config
        )
    except access_service.AuthenticationError as error:
        code, message, reason = _MCP_ACCESS_ERRORS["authentication"][error.code]
        mcp_auth_failures_total.labels(reason=reason).inc()
        raise McpError(code, message) from None
    user = result.principal.to_user_dict()
    return result.token, {
        "id": user["id"],
        "created_at": user["created_at"],
        "auth_generation": user["auth_generation"],
        "session_epoch": user["session_epoch"],
        "username": user["username"],
        "is_admin": user["is_admin"],
        "allowed_roles": result.projected_roles,
    }


# ---------------------------------------------------------------------------
# Text/binary classification constants and helpers for read_file
# ---------------------------------------------------------------------------

TEXT_EXTENSIONS_WHITELIST: frozenset[str] = frozenset(
    {
        "txt",
        "md",
        "rst",
        "json",
        "yaml",
        "yml",
        "toml",
        "xml",
        "html",
        "htm",
        "css",
        "scss",
        "less",
        "csv",
        "tsv",
        "ndjson",
        "jsonl",
        "log",
        "conf",
        "cfg",
        "ini",
        "env",
        "properties",
        "py",
        "js",
        "ts",
        "tsx",
        "jsx",
        "mjs",
        "cjs",
        "vue",
        "svelte",
        "sh",
        "bash",
        "zsh",
        "fish",
        "ps1",
        "sql",
        "go",
        "rs",
        "rb",
        "java",
        "kt",
        "swift",
        "c",
        "cpp",
        "h",
        "hpp",
        "lua",
        "pl",
        "pm",
        "ex",
        "exs",
        "erl",
        "hs",
        "clj",
        "scala",
        "graphql",
        "gql",
        "proto",
    }
)

EXTENSIONLESS_TEXT_BASENAMES: frozenset[str] = frozenset(
    {
        "readme",
        "license",
        "licence",
        "copying",
        "authors",
        "changelog",
        "news",
        "dockerfile",
        "makefile",
        "rakefile",
        "procfile",
        "vagrantfile",
        "gitignore",
        "dockerignore",
        "gitattributes",
    }
)

UNKNOWN_OK_TO_SNIFF: frozenset[str] = frozenset({"data", "out", "dump", "bak"})

KNOWN_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "bmp",
        "ico",
        "svg",
        "mp3",
        "mp4",
        "wav",
        "ogg",
        "flac",
        "avi",
        "mov",
        "mkv",
        "webm",
        "zip",
        "tar",
        "gz",
        "bz2",
        "xz",
        "7z",
        "rar",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "odt",
        "ods",
        "odp",
        "exe",
        "dll",
        "so",
        "dylib",
        "bin",
        "iso",
        "parquet",
        "orc",
        "avro",
        "feather",
        "pyc",
        "class",
        "o",
        "a",
    }
)


def _classify_text(path: str, config: dict) -> tuple[str, str | None]:
    """Classify a file path as text or binary using extension and basename rules.

    Returns (decision, ext) where decision is one of:
    'text:extension' | 'text:extensionless' | 'binary:known' | 'sniff'
    """
    basename = path.split("/")[-1].lower()
    ext = basename.rsplit(".", 1)[-1] if "." in basename else None
    if basename in EXTENSIONLESS_TEXT_BASENAMES:
        return "text:extensionless", None
    if ext is not None:
        custom = set(config.get("mcp_text_extensions", []))
        if ext in TEXT_EXTENSIONS_WHITELIST or ext in custom:
            return "text:extension", ext
        if ext in KNOWN_BINARY_EXTENSIONS:
            return "binary:known", ext
        if ext in UNKNOWN_OK_TO_SNIFF:
            return "sniff", ext
        # Other unknown extension — sniff
        return "sniff", ext
    return "sniff", None


def _is_likely_text_sample(sample: bytes) -> bool:
    """Return True if the sample bytes appear to be valid UTF-8 text.

    Rejects samples containing a NUL byte in the first 1KB (binary indicator).
    Handles partial multibyte sequences at the end of the sample.
    """
    if b"\x00" in sample[:1024]:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # Sample may end in the middle of a multibyte sequence — try trimming.
        for cut in range(1, 4):
            try:
                sample[:-cut].decode("utf-8")
                return True
            except UnicodeDecodeError:
                continue
        return False


# ---------------------------------------------------------------------------
# Parameter schema descriptions
#
# FastMCP builds each tool's JSON Schema from its Python signature via
# Pydantic — it does NOT parse the Google-style `Args:` blocks in the
# docstrings below. Without `Annotated[T, Field(description=...)]`, an agent
# sees bare `{"title": "Role", "type": "string"}` and has no way to learn
# what a role *is* or where to get one. These aliases put that knowledge
# where the agent actually receives it; the docstrings stay as the
# human-facing reference (this server's `--help`).
#
# Deliberately NOT adding `minimum`/`maximum` (or any other numeric
# constraint) to max_keys / expires_in: both are CLAMPED, not rejected, by
# the tool bodies below, and both ceilings (mcp_list_max_page_size,
# presigned_url_max_ttl) are operator-configurable. A static `maximum` in
# the schema would let a validating MCP client reject an out-of-range call
# before it ever reaches us — destroying the deliberate "clamp, don't
# reject" behaviour — and would be a lie for any operator who raised the
# ceiling. Descriptions say "clamped" and name the governing config key
# instead; do not "fix" this by adding bounds back.
# ---------------------------------------------------------------------------

RoleParam = Annotated[
    str,
    Field(
        description=(
            "Role to act as — selects which S3 credentials and bucket permissions apply. Not free "
            "text: call list_roles() first to see the role names available to you. Passing a role "
            "you don't have raises ROLE_NOT_ALLOWED and reports your actual allowed roles."
        )
    ),
]

BucketParam = Annotated[
    str,
    Field(
        description=(
            "Bucket name. Must be one of the buckets `role` is allowed to access — call "
            "list_buckets(role) to list them. An unauthorized bucket raises BUCKET_NOT_ALLOWED; a "
            "bucket that simply doesn't exist (for an unrestricted role) raises S3_NOT_FOUND instead."
        )
    ),
]

# Path rules shared with the web routes (Storage strict mode), appended to every path parameter.
_PATH_RULES = (
    ' Surrounding whitespace is trimmed. A leading "/", a `..` path segment (`a..b.txt` is an ordinary '
    "name) or control characters are refused with INVALID_PATH; keys over 1024 UTF-8 bytes with KEY_TOO_LONG. "
    "Backslashes and look-alike characters are literal key bytes."
)
_OBJECT_KEY_RULES = (
    _PATH_RULES + ' A trailing "/" names a folder and is refused with INVALID_PATH — use list_files or '
    "delete_file for folders."
)
_FOLDER_PATH_RULES = (
    _PATH_RULES + ' A trailing "/" is optional. "" is the bucket root; "/" is refused — pass "" for the root.'
)


# ---------------------------------------------------------------------------
# FastMCP instance — must be created at module level (not inside a factory)
# so that lifespan handlers can reach mcp.session_manager. FastMCP's
# session_manager.run() context manager is the only way to initialize the
# task group it needs to handle requests; it must be entered during the
# Starlette/FastAPI lifespan event, not on demand at request time.
#
# See FastMCP.streamable_http_app docstring:
#     "Use this in the lifespan context manager of your Starlette app"
# ---------------------------------------------------------------------------

# Server-level orientation delivered once per connection via
# initialize.instructions. Single server-level string by design: a per-role
# variant was evaluated and rejected (MCP delivers instructions once per
# connection, so a multi-role user would only ever see one role's prompt).
MCP_SERVER_INSTRUCTIONS = """\
another-s3-manager: manage files in S3 and S3-compatible buckets.

Getting oriented: call list_roles first, then list_buckets(role), then
bucket_summary(role, bucket) to learn what a bucket contains — object counts,
sizes, per-prefix breakdown, extension histogram — in one compact call. Drill
into a subtree with bucket_summary(role, bucket, path="some/prefix/"). Only
then use list_files for actual keys and read_file for file contents.

list_files returns actual keys and both modes are bounded by max_keys: in
recursive mode, when is_truncated is true, pass next_continuation_token back
to fetch the next page; in non-recursive mode a truncated listing has no
continuation token — call bucket_summary or retry with recursive=True.

The application's REST API requires a browser session cookie for /api/... routes;
your MCP Bearer token (as3m_...) is not a JWT and will be rejected there. Use /mcp
tools instead. Do not attempt REST calls with the MCP token.
"""

# streamable_http_path="/" so that mounting on FastAPI as app.mount("/mcp", …)
# produces the canonical /mcp endpoint instead of the awkward /mcp/mcp.
# (FastMCP's default streamable_http_path is "/mcp", which double-prefixes.)
mcp = FastMCP("another-s3-manager", instructions=MCP_SERVER_INSTRUCTIONS, streamable_http_path="/")


def _observe_response_size(tool: str, token: Any, payload: dict) -> dict:
    """Record the JSON size of a tool's response payload as a Histogram sample.

    Pass-through helper: returns `payload` unchanged so callers can `return
    _observe_response_size(...)`. The serialization here is best-effort —
    if json.dumps raises, we skip the observation rather than failing the call.

    The bytes count is a proxy for the LLM-input-token cost the agent will pay
    when it reinjects this result into its next prompt (≈4 bytes / token for
    English text). Labeled by tool only — see metrics.mcp_tool_response_bytes
    for the cardinality reasoning. The `token` argument is kept in the
    signature for future log-emit use (token id is already logged via
    logger.info("mcp.<tool>", extra={"user": ...}) in each tool body).
    """
    del token  # unused — see docstring
    try:
        size = len(json.dumps(payload, default=str).encode("utf-8"))
    except (TypeError, ValueError):
        return payload
    from another_s3_manager.metrics import mcp_tool_response_bytes

    mcp_tool_response_bytes.labels(tool=tool).observe(size)
    return payload


# ------------------------------------------------------------------
# list_roles — returns the intersection of user's allowed_roles and
# role names defined in config (only what actually exists).
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def list_roles() -> dict:
    """List role names accessible to the authenticated user.

    Call this FIRST — every other tool needs a role name, and this is how you learn which ones you have.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        visible = access_service.allowed_roles(user, config)
        logger.info("mcp.list_roles", extra={"user": user["username"], "count": len(visible)})
        return _observe_response_size("list_roles", token, {"roles": visible})
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.list_roles.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.list_roles.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.list_roles.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.list_roles.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.list_roles.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.list_roles.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("list_roles", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="list_roles", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="list_roles").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# list_buckets — lists buckets accessible via the given role.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def list_buckets(role: RoleParam) -> dict:
    """List buckets accessible via the given role.

    Call this right after list_roles, before touching files — every other tool needs a bucket name too.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        try:
            buckets = await run_in_threadpool(_storage_service.list_buckets_for_role, role, user)
        except (PermissionError, RoleNotFoundError) as e:
            raise McpError(
                "ROLE_NOT_ALLOWED",
                str(e),
                {"role": role, "allowed_roles": user["allowed_roles"]},
            )
        logger.info("mcp.list_buckets", extra={"user": user["username"], "role": role, "count": len(buckets)})
        return _observe_response_size("list_buckets", token, {"buckets": buckets})
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.list_buckets.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.list_buckets.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.list_buckets.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.list_buckets.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.list_buckets.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.list_buckets.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("list_buckets", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="list_buckets", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="list_buckets").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# list_files — lists files at a path within a bucket.
#
# Two modes, BOTH bounded by the same config-driven max_keys (2026-07-13:
# the non-recursive branch used to be unbounded — a flat bucket with
# thousands of loose keys at one level was the exact firehose this feature
# exists to prevent, reachable with zero optional arguments):
#   recursive=False (default): one level deep, returns sub-directories as
#     {is_directory: true} entries. Use for browsing dir-by-dir. A listing
#     longer than the effective cap is truncated with is_truncated/hint —
#     there is no continuation token for this mode (see the hint text).
#   recursive=True: flat list of all keys under `path`, paginated via
#     continuation_token. Use for counting/searching/processing whole subtrees
#     without N+1 calls. Returns up to max_keys (config-driven default
#     mcp_list_page_size, ceiling mcp_list_max_page_size) per call; pass back
#     next_continuation_token to get the next page.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def list_files(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str,
        Field(
            description=(
                "Directory-style prefix (a full path segment, not a partial name) to scope the "
                'listing, normalized to end with "/". "rep" will NOT match a key like "reports.csv" — '
                'use "reports" to scope to that directory. "" (default) lists the bucket root. '
                "Non-recursive mode returns one level directly under the prefix, with sub-directories "
                "as `is_directory: true` entries; recursive mode returns a flat list of every key "
                "under the prefix." + _FOLDER_PATH_RULES
            )
        ),
    ] = "",
    recursive: Annotated[
        bool,
        Field(
            description=(
                "If True, return a flat, paginated list of every key under `path` — use for "
                "counting/searching/processing a whole subtree without N+1 calls. If False (default), "
                "list only one level deep, with sub-directories returned as `is_directory: true` "
                "entries — use for interactive dir-by-dir browsing."
            )
        ),
    ] = False,
    max_keys: Annotated[
        int | None,
        Field(
            description=(
                "Maximum entries to return in this call, in EITHER mode. Defaults to the "
                "server-configured page size (`mcp_list_page_size`, normally 1000). Values above the "
                "server ceiling (`mcp_list_max_page_size`, normally 10000) are CLAMPED down to that "
                "ceiling, not rejected — you will never get an error for asking too big, just fewer "
                "keys than requested. Values of 0 or below are floored up to 1 — you will never get "
                "zero results back because of this parameter."
            )
        ),
    ] = None,
    continuation_token: Annotated[
        str | None,
        Field(
            description=(
                "Opaque pagination cursor. Pass back `next_continuation_token` from a previous "
                "recursive=True call to fetch the next page. Only meaningful when recursive=True — a "
                "truncated non-recursive listing has no continuation token; it returns is_truncated "
                "and a hint pointing at bucket_summary or recursive=True instead."
            )
        ),
    ] = None,
) -> dict:
    """List files at a path within a bucket. Returns ACTUAL KEYS — to learn
    what a bucket contains (counts, sizes, prefix breakdown), call
    bucket_summary instead: one compact call, no paging.

    Args:
        role: Role name (must be in user's allowed_roles).
        bucket: Bucket name (must be in role's allowed_buckets if configured).
        path: Prefix to scope the listing. "" = bucket root.
        recursive: If True, returns a flat list of all keys under path with
            pagination. If False (default), one level deep with directory entries.
        max_keys: Max entries per call, in EITHER mode. Defaults to the
            server-configured page size (mcp_list_page_size, normally 1000);
            values above the server ceiling (mcp_list_max_page_size) are
            clamped, not rejected.
        continuation_token: Pass back next_continuation_token from the previous
            recursive call to get the next page. Not applicable when
            recursive=False — a truncated non-recursive listing has no
            continuation token (see is_truncated/hint below).

    Returns:
        Non-recursive: {"files": [{name, is_directory, size, last_modified?}, ...],
                         "is_truncated"?: true, "hint"?: str}
            is_truncated/hint are present ONLY when the listing was cut —
            absent, not null/false, on a short listing.
        Recursive: {"files": [{key, size, last_modified}, ...],
                    "is_truncated": bool, "next_continuation_token": str|null,
                    "key_count": int, "hint"?: str}
            is_truncated is always present here; "hint" is present only when
            is_truncated is true.
        A recursive page can be LARGE (~160 KB at 1000 keys). When
        is_truncated is true, pass next_continuation_token back to continue
        paging — or use bucket_summary for the shape of the bucket in one call.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        try:
            config = _config_module.load_config(force_reload=False)
            # Resolution rules (2026-07-12 design, extended 2026-07-13 to
            # bound the non-recursive branch too — see the module comment
            # above): floors of 1 on both keys; the ceiling wins over the
            # default page size; an agent-supplied max_keys is clamped to
            # the ceiling, never rejected. Per-S3-request MaxKeys is the
            # remaining budget capped at 1000 inside the recursive helper
            # (storage.remaining_page_size) — S3's own limit, not configurable.
            page_size = max(1, int(config.get("mcp_list_page_size", 1000)))
            ceiling = max(1, int(config.get("mcp_list_max_page_size", 10_000)))
            # Floor of 1 on the RESULT too, not just the two config inputs: an
            # agent-supplied max_keys=0 (or negative) must not collapse the
            # non-recursive branch to an empty, "is_truncated" response — the
            # recursive helper already re-floors internally
            # (list_objects_recursive_for_role: max(1, min(...))), so this
            # keeps both modes consistent instead of only fixing one.
            effective_max_keys = max(1, min(max_keys if max_keys is not None else page_size, ceiling))
            if recursive:
                # Normalize path → S3 prefix (no leading slash; trailing slash
                # only if non-empty so we don't accidentally match other names).
                prefix = _storage.folder_prefix(_checked_path(_storage.folder_path, path, "list_files"))
                result = await run_in_threadpool(
                    _storage_service.list_objects_recursive_for_role,
                    role,
                    bucket,
                    prefix,
                    user,
                    max_keys=effective_max_keys,
                    continuation_token=continuation_token,
                    max_page_size=ceiling,
                )
                if result.get("is_truncated"):
                    # Redirect at the exact moment the recorded incident went
                    # off the rails. Only on truncated recursive pages — the
                    # field is absent (not null) otherwise.
                    result["hint"] = (
                        "This is the first page of a larger listing. Pass "
                        "next_continuation_token to page through keys, or call "
                        "bucket_summary(role, bucket, path) to get counts, sizes "
                        "and the prefix breakdown in one compact call."
                    )
            else:
                # s3_client.list_objects_for_role still walks the WHOLE level
                # (unchanged — the web UI relies on that helper too); what we
                # bound here is the AGENT'S CONTEXT, i.e. what this tool
                # returns. No continuation token exists for a non-recursive
                # listing, so we do not invent one — the hint below points at
                # the two real alternatives instead.
                #
                # Normalize away a trailing slash before calling
                # list_objects_for_role: that helper appends "/" onto path
                # itself (`prefix = path + "/" if path else ""`), so a
                # caller-supplied trailing slash used to double up into "//"
                # and S3 silently returned an empty listing — no error, just
                # nothing. bucket_summary's own path description shows the
                # trailing-slash form, so this tool was steering agents
                # straight into it. The recursive branch already normalizes
                # via path.strip("/") above; mirror that here.
                normalized_path = _checked_path(_storage.folder_path, path, "list_files")
                files = await run_in_threadpool(
                    _storage_service.list_objects_for_role, role, bucket, normalized_path, user
                )
                result = {"files": files}
                if len(files) > effective_max_keys:
                    result["files"] = files[:effective_max_keys]
                    result["is_truncated"] = True
                    result["hint"] = (
                        f"This directory listing was cut at {effective_max_keys} entries. "
                        "There is no continuation token for a non-recursive listing — call "
                        "bucket_summary(role, bucket, path) for counts and the prefix "
                        "breakdown, or list_files(..., recursive=True) to page through "
                        "every key."
                    )
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        logger.info(
            "mcp.list_files",
            extra={
                "user": user["username"],
                "role": role,
                "bucket": bucket,
                "path": path,
                "recursive": recursive,
                "count": len(result["files"]),
            },
        )
        return _observe_response_size("list_files", token, result)
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.list_files.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.list_files.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.list_files.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.list_files.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.list_files.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.list_files.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("list_files", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="list_files", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="list_files").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# bucket_summary — one-call compact digest of a bucket / prefix.
# Read-only; the remedy for the "list_files firehose" failure mode.
# All S3 work and permission checks live in
# s3_client.summarize_bucket_for_role — this stays a thin wrapper.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def bucket_summary(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str,
        Field(
            description=(
                "Directory-style prefix (a full path segment, not a partial name) to scope the "
                'summary, normalized to end with "/". "" (default) summarizes the whole bucket. Pass '
                '"some/subdir" to drill into just that subtree — a partial name like "some/sub" will '
                "NOT match it." + _FOLDER_PATH_RULES
            )
        ),
    ] = "",
) -> dict:
    """Summarize what's in a bucket (or under a prefix) in ONE compact call:
    object count, total size, per-prefix breakdown, extension histogram,
    largest objects, modified range. Use this FIRST when asked what a bucket
    contains — do not page through list_files. Drill down by passing path.
    Reported "ext" values are capped at 16 characters.

    IMPORTANT — when the bucket exceeds the scan cap, `complete` is false and
    a `note` field explains that root_objects, extensions, largest_objects
    and the oldest/newest_modified range cover ONLY the scanned range (keys
    up to `scan_stopped_at`, in S3's lexicographic order) and can
    UNDER-REPORT: a prefix alone larger than the cap can hide a loose object
    at the bucket root, or the single largest object in the whole bucket, if
    either happens to sort later. Only total_objects/total_bytes (nulled)
    and each prefix's own `coverage` (complete/partial/not_scanned) are safe
    to treat as exact on a partial scan — everything else in the response is
    a lower bound, not a total. Narrow with `path` or raise
    mcp_summary_max_keys for a trustworthy full-bucket answer.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        max_keys = int(config.get("mcp_summary_max_keys", 50_000))
        prefix_scan_pages = int(config.get("mcp_summary_prefix_scan_pages", 20))
        # Normalize path → S3 prefix, exactly like list_files recursive mode.
        prefix = _storage.folder_prefix(_checked_path(_storage.folder_path, path, "bucket_summary"))
        try:
            result = await run_in_threadpool(
                _storage_service.summarize_bucket_for_role,
                role,
                bucket,
                prefix,
                user,
                max_keys=max_keys,
                prefix_scan_pages=prefix_scan_pages,
            )
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        logger.info(
            "mcp.bucket_summary",
            extra={
                "user": user["username"],
                "role": role,
                "bucket": bucket,
                "path": path,
                "scanned_objects": result["scanned_objects"],
                "complete": result["complete"],
            },
        )
        return _observe_response_size("bucket_summary", token, result)
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.bucket_summary.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.bucket_summary.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.bucket_summary.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.bucket_summary.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.bucket_summary.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.bucket_summary.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("bucket_summary", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="bucket_summary", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="bucket_summary").observe(time.perf_counter() - start)


def _estimate_base64_decoded_size(content_base64: str) -> int:
    """Estimate the decoded byte size of a base64 string WITHOUT decoding it.

    Base64 encodes 3 raw bytes as 4 characters, padded with '=' at the end so
    the encoded length is always a multiple of 4. This inverts that: strip up
    to two trailing '=' padding characters from the count, then convert the
    remaining character count back to bytes. Deliberately approximate (it
    does not validate the string is well-formed base64 — that check still
    happens in b64decode afterward) — its only job is to reject an oversized
    payload BEFORE paying for the full decode.

    Padding is capped at 2 characters by construction (only the last two
    characters of the string are ever inspected for '='): legitimate base64
    padding is never more than two '=' characters, so a malformed string with
    a longer run of '=' must not be allowed to inflate `padding` past 2 — that
    would make the estimate go negative and sail past the size check below
    without ever exercising it. A malformed tail instead makes the estimate
    LARGER than the true decoded size (safe: more likely to reject, never to
    under-count), and b64decode(validate=True) still rejects the malformed
    input afterward regardless. The estimate is also clamped at 0 as a second,
    independent guard against ever returning a negative value.
    """
    length = len(content_base64)
    tail = content_base64[-2:]
    padding = len(tail) - len(tail.rstrip("="))
    estimate = (length * 3 // 4) - padding
    return max(estimate, 0)


# ------------------------------------------------------------------
# upload_file — upload a file to a bucket. Content as base64.
# WRITE TOOL: gated by assert_write_allowed.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
async def upload_file(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str,
        Field(
            description=(
                'Full S3 key to write to (not a prefix), e.g. "reports/2026/q1.csv". Creates the '
                "object if absent, OVERWRITES it if present — there is no existence check first." + _OBJECT_KEY_RULES
            )
        ),
    ],
    content_base64: Annotated[
        str,
        Field(
            description=(
                "File content, base64-encoded (standard alphabet, padded; no embedded newlines/whitespace "
                "— those are rejected as INVALID_INPUT). The decoded size is bounded by the server's "
                "operator-configured max_file_size (default 100 MB, the same limit as the web UI's upload "
                "route): a larger payload is rejected with FILE_TOO_LARGE before it is decoded. The whole "
                "string is decoded into server memory before upload, so prefer the low-MB range."
            )
        ),
    ],
) -> dict:
    """Upload a file to a bucket (WRITE operation — creates or overwrites the
    object at `path`). Content must be base64-encoded. Blocked for read-only
    tokens and when the server disables MCP writes. Rejected with
    FILE_TOO_LARGE before decoding if the payload exceeds the server's
    max_file_size limit."""
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        assert_write_allowed(token, "upload_file", config)

        # Layer 2 (defense in depth): reject an oversized upload BEFORE
        # b64decode ever runs — the real transport-level bound lives in
        # main.py's _mcp_body_guard middleware (Layer 1), which rejects the
        # request before its body is even read off the socket. This check
        # exists for the cases the middleware ceiling deliberately allows
        # through (its ceiling has JSON-envelope headroom baked in) and,
        # more importantly, gives the AGENT an actionable error instead of a
        # transport-level rejection it cannot interpret.
        # Shared with main.py's web-upload guard/route (config.py's single
        # implementation, passed the already-loaded config to avoid a
        # redundant load_config call) — see config.resolve_max_file_size's
        # docstring for why this used to be a hand-copy and isn't anymore.
        max_file_size = _config_module.resolve_max_file_size(config)
        estimated_size = _estimate_base64_decoded_size(content_base64)
        try:
            _storage.check_upload_size(estimated_size, max_file_size)
        except _storage.UploadTooLarge:
            upload_rejected_total.labels(reason="size_limit").inc()
            raise McpError(
                "FILE_TOO_LARGE",
                f"Upload of ~{estimated_size} bytes exceeds the server's max_file_size limit of {max_file_size}",
                {
                    "estimated_size": estimated_size,
                    "max_file_size": max_file_size,
                    "hint": "Reduce the file size, or ask the operator to raise max_file_size.",
                },
            )

        try:
            content = base64.b64decode(content_base64, validate=True)
        except (binascii.Error, ValueError) as e:
            raise McpError("INVALID_INPUT", f"content_base64 is not valid base64: {e}", {"tool": "upload_file"})
        path = _checked_object_key(path, "upload_file")
        content_disposition = _storage.upload_content_disposition(path, config.get("upload_inline_extensions", []))
        try:
            await run_in_threadpool(
                _storage_service.put_object_for_role,
                role,
                bucket,
                path,
                content,
                user,
                content_disposition=content_disposition,
            )
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        logger.info(
            "mcp.upload_file",
            extra={"user": user["username"], "role": role, "bucket": bucket, "path": path, "size": len(content)},
        )
        return _observe_response_size(
            "upload_file", token, {"ok": True, "bucket": bucket, "path": path, "size": len(content)}
        )
    except McpError as e:
        error_code = e.code
        raise
    except MoveError as e:
        error_code = e.code
        raise McpError(e.code, str(e), {"http_status": e.http_status}) from None
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.upload_file.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.upload_file.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.upload_file.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.upload_file.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.upload_file.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.upload_file.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("upload_file", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="upload_file", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="upload_file").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# delete_file — delete a file from a bucket.
# WRITE TOOL: gated by assert_write_allowed.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
async def delete_file(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str,
        Field(
            description=(
                'Full S3 key to delete. A path whose very last character is "/" deletes the entire folder '
                "recursively (every key under that prefix), not just one object — there is no confirmation "
                'step, this is DESTRUCTIVE ("logs/ " with trailing whitespace is the single key "logs"). '
                '"" is the bucket root and is refused with ROOT_PATH.' + _PATH_RULES
            )
        ),
    ],
) -> dict:
    """Delete a file from a bucket (WRITE / DESTRUCTIVE operation — the object is
    permanently removed; a `path` ending in "/" deletes the whole folder
    recursively). Blocked for read-only tokens, when the server disables MCP
    writes, and when deletion is disabled server-wide or for the role.

    Args:
        role: Role name (must be in user's allowed_roles).
        bucket: Bucket name (must be in role's allowed_buckets if configured).
        path: Full S3 key to delete — exactly that object, nothing else. A
            trailing "/" changes this into a RECURSIVE FOLDER DELETE: every
            object nested under that prefix is removed. Omit the trailing
            slash unless a whole folder is genuinely meant to be wiped.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        assert_write_allowed(token, "delete_file", config)
        path = _checked_path(_storage.delete_target, path, "delete_file")
        try:
            _storage_service.validate_bucket_access(role, bucket, user)
            assert_write_allowed(token, "delete_file", config, role)
            await run_in_threadpool(_storage_service.delete_object_for_role, role, bucket, path, user)
        except FileNotFoundError:
            raise McpError("FILE_NOT_FOUND", "Object not found", {"bucket": bucket, "path": path})
        except AccessDenied as error:
            raise _access_error(error, "delete_file", context="delete") from None
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        logger.info(
            "mcp.delete_file",
            extra={"user": user["username"], "role": role, "bucket": bucket, "path": path},
        )
        return _observe_response_size("delete_file", token, {"ok": True, "bucket": bucket, "path": path})
    except McpError as e:
        error_code = e.code
        raise
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        mapped = _storage_error_to_mcp(e)
        error_code = mapped.code
        logger.warning("mcp.delete_file.s3_operation_error", extra={"boto_code": e.code})
        raise mapped from None
    except Exception as error:
        unexpected = _unexpected_tool_error("delete_file", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="delete_file", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="delete_file").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# read_file — download and return a text file from a bucket.
# Uses HEAD-first pipeline: size check → classification → download.
# AppFlow regression: S3 Content-Type metadata is IGNORED; classification
# is driven by extension whitelist and UTF-8 sniffing only.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def read_file(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[str, Field(description="Full S3 key to read (not a prefix)." + _OBJECT_KEY_RULES)],
    force_text: Annotated[
        bool,
        Field(
            description=(
                "Skip binary detection and decode the object as UTF-8 with errors='replace' "
                "(undecodable bytes become the U+FFFD replacement character). Only set this when you "
                "already know the file is text despite failing the server's extension/content sniffing "
                "heuristics — otherwise the server refuses binary-looking files with BINARY_CONTENT and "
                "points you at presigned_url instead."
            )
        ),
    ] = False,
) -> dict:
    """Download a text file's FULL CONTENTS into your context. Call this only when you actually need to
    read/quote/analyze what's inside a specific, already-known-text file.

    Do NOT call this to check whether a file exists, how big it is, or what
    type it is — that's get_object_metadata (no download, cheap, use it
    first if you're unsure). Do NOT call this for binary files (images,
    archives, PDFs, executables, media) or for a file you intend to hand to
    a user rather than read yourself — that's presigned_url, a link instead
    of bytes through your context.

    Performs HEAD first so oversized or binary files are refused before
    download: FILE_TOO_LARGE and BINARY_CONTENT errors both name
    presigned_url as the alternative. Set force_text=True to skip binary
    detection and decode with errors='replace' (undecodable bytes become the
    UTF-8 replacement character).
    """
    error_code = "none"
    start_t = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        effective_max = access_service.effective_read_cap(
            token.max_read_bytes, _config_module.resolve_global_read_cap(config)
        )
        path = _checked_object_key(path, "read_file")

        try:
            size = await run_in_threadpool(_storage_service.head_object_for_role, role, bucket, path, user)
        except FileNotFoundError:
            raise McpError("FILE_NOT_FOUND", "Object not found", {"bucket": bucket, "path": path})
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})

        # Early refusal on the HEAD size; the read below enforces the same cap on the bytes it gets.
        try:
            _storage.check_read_size(size, effective_max)
        except _storage.ReadTooLarge as error:
            raise _file_too_large(error) from None

        ext: str | None = None
        if force_text:
            decision = "forced"
        else:
            kind, ext = _classify_text(path, config)
            if kind == "binary:known":
                mcp_reads_refused_total.labels(tool="read_file", reason="binary_content").inc()
                raise McpError(
                    "BINARY_CONTENT",
                    f"File appears binary (size {size}, ext .{ext}). Use force_text=true if you know better.",
                    {
                        "bucket": bucket,
                        "path": path,
                        "size": size,
                        "ext": ext,
                        "hint": "Use force_text=true to decode anyway, or the presigned_url tool for a download link",
                    },
                )
            elif kind == "text:extension":
                decision = "extension"
            elif kind == "text:extensionless":
                decision = "extensionless"
            else:  # sniff
                sample = await run_in_threadpool(
                    _storage_service.read_object_range_for_role, role, bucket, path, 0, 8191, user
                )
                if _is_likely_text_sample(sample):
                    decision = "sniffed"
                else:
                    mcp_reads_refused_total.labels(tool="read_file", reason="binary_content").inc()
                    raise McpError(
                        "BINARY_CONTENT",
                        f"File appears binary (size {size}). Use force_text=true if you know better.",
                        {
                            "bucket": bucket,
                            "path": path,
                            "size": size,
                            "ext": ext,
                            "hint": "Use force_text=true to decode anyway, or the presigned_url tool for a download link",
                        },
                    )

        try:
            raw = await run_in_threadpool(
                _storage_service.read_object_for_role, role, bucket, path, user, max_bytes=effective_max
            )
        except _storage.ReadTooLarge as error:
            # The object grew (or was replaced) between the HEAD and the GET.
            raise _file_too_large(error) from None
        mcp_bytes_read_total.labels(bucket=bucket).inc(len(raw))

        # Strip UTF-8 BOM silently if present.
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]

        if force_text:
            content = raw.decode("utf-8", errors="replace")
        else:
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                mcp_reads_refused_total.labels(tool="read_file", reason="binary_content").inc()
                raise McpError(
                    "BINARY_CONTENT",
                    f"File could not be decoded as UTF-8 (size {size}). Use force_text=true.",
                    {
                        "bucket": bucket,
                        "path": path,
                        "size": size,
                        "hint": "Use force_text=true to decode anyway, or the presigned_url tool for a download link",
                    },
                )

        logger.info(
            "mcp.read_file",
            extra={
                "user": user["username"],
                "role": role,
                "bucket": bucket,
                "path": path,
                "size": size,
                "detection": decision,
            },
        )
        return _observe_response_size(
            "read_file",
            token,
            {
                "content": content,
                "encoding": "utf-8",
                "size": size,
                "detection": decision,
                "bucket": bucket,
                "path": path,
            },
        )
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.read_file.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.read_file.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.read_file.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.read_file.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.read_file.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        # Unknown S3 subclass — still better than INTERNAL_ERROR.
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.read_file.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("read_file", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="read_file", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="read_file").observe(time.perf_counter() - start_t)


# ------------------------------------------------------------------
# copy_object — server-side copy (optionally move/rename) within a role.
# WRITE TOOL: gated by assert_write_allowed; delete_source also needs deletion.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
async def copy_object(
    role: RoleParam,
    source_bucket: Annotated[
        str,
        Field(
            description=(
                "Bucket the object is copied FROM. Must be accessible to `role` — call list_buckets(role) to check."
            )
        ),
    ],
    source_path: Annotated[
        str, Field(description="Full S3 key of the object to copy FROM (not a prefix)." + _OBJECT_KEY_RULES)
    ],
    dest_bucket: Annotated[
        str,
        Field(
            description=(
                "Bucket the object is copied TO. Must be accessible to `role` too — the same role's "
                "credentials perform both sides of the copy. Call list_buckets(role) to check."
            )
        ),
    ],
    dest_path: Annotated[
        str,
        Field(
            description=(
                "Full S3 key to copy TO (not a prefix). OVERWRITES any existing object at this key; "
                "there is no existence check first." + _OBJECT_KEY_RULES
            )
        ),
    ],
    delete_source: Annotated[
        bool,
        Field(
            description=(
                "If True, delete the source object after a successful copy — this turns the call into "
                "a MOVE/RENAME rather than a copy. DESTRUCTIVE and irreversible, and additionally "
                "requires deletion to be enabled server-wide and for the role. Changed sources or revoked permissions are kept; inspect source_kept_reason. "
                "Writes through this ASM server are coordinated; external clients and other replicas are not: on an unversioned "
                "bucket whose backend ignores If-Match on DELETE (e.g. MinIO), or with a metadata-only overwrite on any backend, an "
                "external write in the final moment before the delete can be lost. Enable bucket versioning to keep it."
            )
        ),
    ] = False,
) -> dict:
    """Copy an object to a new location (WRITE operation — overwrites the
    object at `dest_path` if one already exists; there is no existence
    check first).

    Server-side copy within one role's credentials — source and destination
    buckets must both be accessible to `role`. Set delete_source=true to MOVE
    (or rename) instead of copy: the source is deleted after a successful copy,
    which additionally requires deletion to be enabled server-wide and for the role.
    If permission is revoked or the source changes after copying, the source stays.
    SOURCE_CHANGED reports copied=false if the conditional copy failed, otherwise
    copied=true and moved=false. With a real VersionId, deletion adds a delete
    marker and keeps all versions, including concurrent writes the marker may hide.
    Every guarded delete uses If-Match; backends ignoring it, and metadata-only
    overwrites, retain a final race with writers outside this ASM process. Blocked for
    read-only tokens and when the server disables MCP writes.
    """
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        assert_write_allowed(token, "copy_object", config)
        source_path = _checked_object_key(source_path, "copy_object")
        dest_path = _checked_object_key(dest_path, "copy_object")
        try:
            if delete_source:
                result = await run_in_threadpool(
                    _storage_service.move_object_for_role,
                    role,
                    source_bucket,
                    source_path,
                    dest_bucket,
                    dest_path,
                    user,
                )
            else:
                await run_in_threadpool(
                    _storage_service.copy_object_for_role,
                    role,
                    source_bucket,
                    source_path,
                    dest_bucket,
                    dest_path,
                    user,
                )
                result = {
                    "ok": True,
                    "copied": True,
                    "moved": False,
                    "source_kept_reason": None,
                    "message": "Copy complete",
                }
        except AccessDenied as error:
            raise _access_error(error, "copy_object", context="move") from None
        except FileNotFoundError as error:
            raise McpError("FILE_NOT_FOUND", str(error), {"bucket": source_bucket, "path": source_path}) from None
        except (PermissionError, RoleNotFoundError) as error:
            raise McpError(_grant_denial_code(error), str(error)) from None
        source_kept_reason = result["source_kept_reason"]
        moved = result["moved"]
        if source_kept_reason:
            error_code = source_kept_reason
            if source_kept_reason not in {"SOURCE_CHANGED", "S3_ACCESS_DENIED", "SOURCE_DELETE_FAILED"}:
                mapped = _access_error(
                    AccessDenied(source_kept_reason, result["message"]), "copy_object", context="copied"
                )
                source_kept_reason = error_code = mapped.code
                result["message"] = mapped.message
        logger.info(
            "mcp.copy_object",
            extra={
                "user": user["username"],
                "role": role,
                "source_bucket": source_bucket,
                "source_path": source_path,
                "dest_bucket": dest_bucket,
                "dest_path": dest_path,
                "moved": moved,
                "source_kept_reason": source_kept_reason,
            },
        )
        return _observe_response_size(
            "copy_object",
            token,
            {
                **result,
                "source_bucket": source_bucket,
                "source_path": source_path,
                "dest_bucket": dest_bucket,
                "dest_path": dest_path,
                "moved": moved,
                "source_kept_reason": source_kept_reason,
            },
        )
    except McpError as e:
        error_code = e.code
        raise
    except MoveError as e:
        error_code = e.code
        raise _storage_error_to_mcp(e) from None
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.copy_object.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.copy_object.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.copy_object.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.copy_object.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.copy_object.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.copy_object.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("copy_object", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="copy_object", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="copy_object").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# get_object_metadata — HEAD an object; no download. Read-only.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def get_object_metadata(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str,
        Field(
            description=(
                "Full S3 key to inspect (not a prefix). No object bytes are downloaded — only a HEAD request."
                + _OBJECT_KEY_RULES
            )
        ),
    ],
) -> dict:
    """Return object metadata (size, last_modified, content_type, etag) without
    downloading it. Read-only — useful to inspect a file before read_file or
    before handing out a presigned_url."""
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        path = _checked_object_key(path, "get_object_metadata")
        try:
            meta = await run_in_threadpool(_storage_service.get_object_metadata_for_role, role, bucket, path, user)
        except FileNotFoundError:
            raise McpError("FILE_NOT_FOUND", "Object not found", {"bucket": bucket, "path": path})
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        logger.info(
            "mcp.get_object_metadata",
            extra={"user": user["username"], "role": role, "bucket": bucket, "path": path},
        )
        return _observe_response_size("get_object_metadata", token, {"bucket": bucket, "path": path, **meta})
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.get_object_metadata.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.get_object_metadata.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.get_object_metadata.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.get_object_metadata.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.get_object_metadata.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.get_object_metadata.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("get_object_metadata", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="get_object_metadata", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="get_object_metadata").observe(time.perf_counter() - start)


# ------------------------------------------------------------------
# presigned_url — time-limited GET URL for an object. Read-only.
# ------------------------------------------------------------------
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def presigned_url(
    role: RoleParam,
    bucket: BucketParam,
    path: Annotated[
        str, Field(description="Full S3 key to generate a download link for (not a prefix)." + _OBJECT_KEY_RULES)
    ],
    expires_in: Annotated[
        int | None,
        Field(
            description=(
                "Requested link lifetime in seconds. Omit it to get the server's configured default "
                "(presigned_url_default_ttl, 3600 unless the operator changed it). CLAMPED to "
                "[60, presigned_url_max_ttl] from server config (default max 604800 = 7 days, never "
                "above that SigV4 ceiling) — an out-of-range value is silently adjusted into that "
                "window, never rejected."
            )
        ),
    ] = None,
) -> dict:
    """Generate a time-limited download URL for an object (read-only).

    Anyone holding the URL can fetch the object until it expires — hand it to a
    user instead of returning raw file bytes (works for binary files too).
    `expires_in` (seconds) defaults to the server's presigned_url_default_ttl and
    is clamped to [60, presigned_url_max_ttl] from server config (max 7 days).
    The path follows the same key rules as upload_file (INVALID_PATH, KEY_TOO_LONG).
    A role that encrypts with a customer key (SSE-C) can't sign links: PRESIGN_UNAVAILABLE —
    use read_file instead."""
    error_code = "none"
    start = time.perf_counter()
    try:
        token, user = await authenticate_mcp_request(_get_current_request())
        config = _config_module.load_config(force_reload=False)
        # Same bounds and default as the web route; MCP clamps out-of-range lifetimes (documented above).
        default_ttl, max_ttl = _config_module.resolve_presigned_ttls(config)
        clamped = _storage.grant_presigned_ttl(
            expires_in, default_ttl=default_ttl, max_ttl=max_ttl, out_of_range="clamp"
        )
        path = _checked_object_key(path, "presigned_url")
        try:
            # generate_presigned_url_for_role is local crypto, but get_s3_client()
            # underneath can perform a blocking STS assume_role call or refresh
            # expired credentials for assume_role/profile-typed roles.
            url = await run_in_threadpool(
                _storage_service.generate_presigned_url_for_role, role, bucket, path, user, expires_in=clamped
            )
        except (PermissionError, RoleNotFoundError) as e:
            if _grant_denial_code(e) == "BUCKET_NOT_ALLOWED":
                raise McpError("BUCKET_NOT_ALLOWED", str(e), {"bucket": bucket})
            raise McpError("ROLE_NOT_ALLOWED", str(e), {"role": role, "allowed_roles": user["allowed_roles"]})
        except _storage.PresignUnavailable as e:
            # SSE-C roles: agents read the object with read_file instead.
            raise McpError(e.code, str(e), {"role": role}) from None
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=clamped)).isoformat()
        logger.info(
            "mcp.presigned_url",
            extra={"user": user["username"], "role": role, "bucket": bucket, "path": path, "expires_in": clamped},
        )
        return _observe_response_size(
            "presigned_url",
            token,
            {"url": url, "expires_in": clamped, "expires_at": expires_at, "bucket": bucket, "path": path},
        )
    except McpError as e:
        error_code = e.code
        raise
    except S3AccessDeniedError as e:
        error_code = "S3_ACCESS_DENIED"
        logger.warning("mcp.presigned_url.access_denied", extra={"boto_code": e.code})
        raise McpError("S3_ACCESS_DENIED", str(e), {"boto_code": e.code})
    except S3NotFoundError as e:
        error_code = "S3_NOT_FOUND"
        logger.warning("mcp.presigned_url.not_found", extra={"boto_code": e.code})
        raise McpError("S3_NOT_FOUND", str(e), {"boto_code": e.code})
    except S3ConfigError as e:
        error_code = "S3_CONFIG_ERROR"
        logger.warning("mcp.presigned_url.config_error", extra={"boto_code": e.code})
        raise McpError("S3_CONFIG_ERROR", str(e), {"boto_code": e.code})
    except S3NetworkError as e:
        error_code = "S3_NETWORK_ERROR"
        logger.warning("mcp.presigned_url.network_error", extra={"boto_code": e.code})
        raise McpError("S3_NETWORK_ERROR", str(e), {"boto_code": e.code})
    except CredentialsExpiredError as e:
        error_code = "CREDENTIALS_EXPIRED"
        logger.warning("mcp.presigned_url.credentials_expired", extra={"boto_code": e.code})
        raise McpError("CREDENTIALS_EXPIRED", str(e), {"boto_code": e.code})
    except S3OperationError as e:
        error_code = "S3_OPERATION_ERROR"
        logger.warning("mcp.presigned_url.s3_operation_error", extra={"boto_code": e.code})
        raise McpError("S3_OPERATION_ERROR", str(e), {"boto_code": e.code})
    except Exception as error:
        unexpected = _unexpected_tool_error("presigned_url", error)
        error_code = unexpected.code
        raise unexpected
    finally:
        mcp_tool_calls_total.labels(tool="presigned_url", error_code=error_code).inc()
        mcp_tool_duration_seconds.labels(tool="presigned_url").observe(time.perf_counter() - start)


# ---------------------------------------------------------------------------
# Module-level ASGI app — mounted on FastAPI at /mcp.
# Wrapping with _RequestCaptureMiddleware lets tool bodies pull the HTTP
# request out of contextvars to read the Authorization header.
# ---------------------------------------------------------------------------
mcp_asgi_app = _RequestCaptureMiddleware(mcp.streamable_http_app())


def get_mcp_app() -> Any:
    """Backwards-compatible accessor for the wrapped MCP ASGI app.

    Tests and main.py use this; tests can call it any number of times
    without creating a new FastMCP instance (which would re-register tools).
    """
    return mcp_asgi_app
