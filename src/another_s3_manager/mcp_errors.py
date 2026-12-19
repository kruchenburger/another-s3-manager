"""Translate Storage and Access failures to the MCP adapter's public errors."""

from dataclasses import dataclass, field

from prometheus_client import Counter

from another_s3_manager import access as access_service
from another_s3_manager.access import AccessDenied
from another_s3_manager.errors import (
    CredentialsExpiredError,
    MoveError,
    PartialDeleteError,
    RoleNotFoundError,
    RoleUnavailableError,
    S3AccessDeniedError,
    S3ConfigError,
    S3EndpointNotAllowedError,
    S3NetworkError,
    S3NotFoundError,
    S3OperationError,
)
from another_s3_manager.metrics import mcp_writes_denied_total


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
        # mcp_oauth.personal_tokens refuses this account's PATs; they are kept, not revoked.
        access_service.PAT_NOT_ALLOWED: (
            "PAT_NOT_ALLOWED",
            access_service.PAT_NOT_ALLOWED_MESSAGE,
            "invalid_token",
        ),
    },
}
# The OAuth branch of the bearer dispatcher (1.8.0): one answer for every grant refusal.
_MCP_ACCESS_ERRORS["authentication"].update(
    {
        "oauth_invalid_token": ("INVALID_TOKEN", "Invalid, expired or revoked token", "invalid_token"),
        "oauth_disabled": ("INVALID_TOKEN", "Connecting apps is turned off on this server", "invalid_token"),
    }
)
# Write-gate refusals that read differently for an app connected through OAuth (spec 4.3).
READ_ONLY_GRANT_MESSAGE = (
    "This app was connected read-only. Disconnect it in ASM and connect again with changes allowed."
)
_MCP_ACCESS_ERRORS["gate_oauth"] = {
    "read_only_token": ("READ_ONLY_GRANT", READ_ONLY_GRANT_MESSAGE, "read_only_token"),
}
for _code in access_service.CURRENT_ACCOUNT_DENIALS:
    _MCP_ACCESS_ERRORS["authentication"][_code] = (*_MCP_ACCESS_ERRORS["gate"][_code][:2], "invalid_token")


def map_access_error(
    error: AccessDenied, tool: str, *, context: str, denials: Counter, bearer_kind: str = "pat"
) -> McpError:
    """Translate Access once, preserving each adapter call site's public contract."""
    table = _MCP_ACCESS_ERRORS["gate"]
    if bearer_kind == "oauth" and error.code in _MCP_ACCESS_ERRORS["gate_oauth"]:
        table = _MCP_ACCESS_ERRORS["gate_oauth"]
    code, message, reason = table.get(error.code, (error.code, None, None))
    message = error.message if message is None else message
    if reason is not None:
        denials.labels(tool=tool, reason=reason).inc()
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
    S3EndpointNotAllowedError: lambda error: McpError(error.code, str(error)),
    RoleUnavailableError: lambda error: McpError(error.code, str(error), {"http_status": error.http_status}),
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


# A check before any S3 request can refuse with these, so every tool reports them by name.
_RECHECK_REFUSALS = frozenset({"ROLE_CHANGED", "ACCESS_DENIED"})


def map_storage_error(
    exc: Exception,
    *,
    tool: str,
    bucket: str | None = None,
    path: str | None = None,
    role: str | None = None,
    allowed_roles: list[str] | None = None,
    denials: Counter = mcp_writes_denied_total,
) -> McpError:
    """Map a failure caught at a tool's Storage boundary, preserving its public details."""
    if isinstance(exc, FileNotFoundError):
        message = str(exc) if tool == "copy_object" else "Object not found"
        return McpError("FILE_NOT_FOUND", message, {"bucket": bucket, "path": path})

    if isinstance(exc, AccessDenied) and exc.code == "writes_disabled" and tool != "delete_file":
        # The write prohibition was turned on while the tool ran.
        return map_access_error(exc, tool, context="gate", denials=denials)
    # AccessDenied is a PermissionError. Only delete and move carry policy context.
    if isinstance(exc, AccessDenied) and tool in {"delete_file", "copy_object"}:
        context = "delete" if tool == "delete_file" else "move"
        return map_access_error(exc, tool, context=context, denials=denials)
    if isinstance(exc, (PermissionError, RoleNotFoundError)):
        if tool == "copy_object":
            return McpError(_grant_denial_code(exc), str(exc))
        if tool != "list_buckets" and _grant_denial_code(exc) == "BUCKET_NOT_ALLOWED":
            return McpError("BUCKET_NOT_ALLOWED", str(exc), {"bucket": bucket})
        return McpError("ROLE_NOT_ALLOWED", str(exc), {"role": role, "allowed_roles": allowed_roles})

    # Only delete exposes partial-delete counts. Upload exposes a move's status alone.
    if isinstance(exc, MoveError) and tool == "upload_file":
        return McpError(exc.code, str(exc), {"http_status": exc.http_status})
    for error_type, mapper in _STORAGE_ERROR_MAPPINGS.items():
        if (
            error_type is MoveError
            and tool not in {"copy_object", "delete_file"}
            and getattr(exc, "code", None) not in _RECHECK_REFUSALS
        ):
            continue
        if error_type is PartialDeleteError and tool != "delete_file":
            continue
        if isinstance(exc, error_type):
            return mapper(exc)
    raise TypeError("Expected a Storage error")
