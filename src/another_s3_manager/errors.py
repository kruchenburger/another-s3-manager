"""Typed exceptions for S3 operations.

Every layer that talks to boto3 raises one of these (instead of bare
`ValueError("...")` or `RuntimeError("...")`). HTTP and MCP boundary
handlers catch the base `S3OperationError` and map `.code` + `.http_status`
to the appropriate response.

The `code` field carries the raw boto error code (e.g. "AccessDenied",
"NoSuchBucket", "InvalidRegion") so frontends and AI agents can render
specific guidance instead of a generic "something failed".
"""

from __future__ import annotations

import logging
import re
from contextvars import ContextVar
from typing import ClassVar
from urllib.parse import urlsplit

from botocore.exceptions import HTTPClientError
from botocore.parsers import ResponseParserError

from another_s3_manager import storage

logger = logging.getLogger(__name__)

safe_storage_logging = ContextVar("safe_storage_logging", default=False)


class SafeStorageLogFilter(logging.Filter):
    """Suppress raw SDK diagnostics only within the new folder/move operations."""

    def filter(self, record):
        if safe_storage_logging.get():
            record.msg = "S3 operation during a folder operation; raw storage diagnostics suppressed"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
            standard = logging.LogRecord("", 0, "", 0, "", (), None).__dict__
            for key in list(record.__dict__):
                if key not in standard and key not in {"message", "asctime"}:
                    record.__dict__[key] = "[redacted]"
        return True


class S3OperationError(Exception):
    """Base class for typed S3 errors.

    Subclasses set their default `http_status` via a class-level attribute;
    callers can still override per-call by passing `http_status=...`.
    """

    # Subclasses override this. The base default is 500 (server error).
    default_http_status: ClassVar[int] = 500

    def __init__(self, code: str, message: str, http_status: int | None = None) -> None:
        self.code = code
        self.http_status = http_status if http_status is not None else self.default_http_status
        super().__init__(message)


class PartialDeleteError(S3OperationError):
    """A directory delete completed with explicit per-key failures."""

    def __init__(self, deleted_count: int, failed: dict[str, str]):
        self.deleted_count = deleted_count
        self.failed = dict(failed)
        key, code = next(iter(self.failed.items()))
        super().__init__(
            "PARTIAL_DELETE",
            f"Deleted {deleted_count} of {deleted_count + len(failed)} objects; "
            f"{len(failed)} could not be deleted (first: {key}: {code})",
            502,
        )

    def detail(self) -> dict:
        return {
            "code": self.code,
            "message": str(self),
            "deleted": self.deleted_count,
            "failed_count": len(self.failed),
        }


class S3ConfigError(S3OperationError):
    """Bad role config — invalid region, malformed endpoint, missing creds."""

    default_http_status: ClassVar[int] = 400


class S3EndpointNotAllowedError(S3OperationError):
    """ASM refused the destination before S3 could receive the request."""

    default_http_status: ClassVar[int] = 403

    def __init__(self, message: str):
        super().__init__("ENDPOINT_NOT_ALLOWED", message)


# Why a stored role can't be used, in words for any caller; the exact reason stays with administrators.
ROLE_UNAVAILABLE_MESSAGES = {
    "ROLE_CREDENTIAL_UNAVAILABLE": "This role's stored credentials could not be read.",
    "ROLE_OPERATOR_APPROVAL_REQUIRED": ("This role requires operator approval before its customer key can be used."),
    "ROLE_CONFIGURATION_INVALID": "This role's configuration is invalid. Ask an administrator to repair it.",
}


class RoleUnavailableError(S3OperationError):
    """The role is stored but can't be used. Other roles are not affected."""

    default_http_status: ClassVar[int] = 503

    def __init__(self, code: str):
        if code not in ROLE_UNAVAILABLE_MESSAGES:
            code = "ROLE_CONFIGURATION_INVALID"
        super().__init__(code, ROLE_UNAVAILABLE_MESSAGES[code])


class MoveError(S3OperationError):
    """Safe boundary error: no storage messages or untrusted identifiers."""

    def __init__(
        self,
        code: str,
        status: int = 400,
        phase: str = "validation",
        key: str | None = None,
        *,
        objects: int | None = None,
        endpoint_refusal: S3EndpointNotAllowedError | None = None,
    ):
        messages = {
            "BUSY": "A move or write is in progress in this folder.",
            "NAME_DOT_DOT": "Names cannot contain '..'.",
            "PLAN_CHANGED": "The source changed. Review the updated move plan and confirm again.",
            "INVALID_NAME": "Choose a valid name of at most 255 characters.",
            "INVALID_KEY": "The object key is unsupported.",
            "KEY_TOO_LONG": "The object key exceeds 1024 UTF-8 bytes.",
            "INVALID_REQUEST": "The request is invalid.",
            "ROLE_REQUIRED": "A storage role is required.",
            "ROLE_CHANGED": "This role changed during the operation. Start the operation again.",
            "ROLE_NOT_FOUND": "The storage role does not exist.",
            **ROLE_UNAVAILABLE_MESSAGES,
            "ACCESS_DENIED": "Access to this storage location is not allowed.",
            "DELETION_DISABLED": "Deletion is disabled by the administrator.",
            "ALREADY_EXISTS": "A file or folder already exists with this name.",
            "CONFLICT": "The destination already exists.",
            "PLAN_CONFLICT": "Selected items have conflicting paths.",
            "SAME_LOCATION": "Choose another location or name.",
            "DESCENDANT": "A folder cannot be moved into itself.",
            "TOO_MANY_OBJECTS": "The move exceeds the object limit; use the AWS CLI.",
            "TOO_MANY_JOBS": "The concurrent move limit has been reached.",
            "PREFLIGHT_LIMIT": "Too many preflights; try again in a minute.",
            "OPERATION_CONFLICT": "This operation id was used for another request.",
            "NOT_FOUND": "The requested resource is not available.",
            "CLEANUP_UNSAFE": "Cleanup is unavailable after source deletion has started.",
            "DESTINATION_APPEARED": "The destination appeared during the move; originals were left in place.",
            "SOURCE_CHANGED": "The source changed during the move and was left in place; the destination has the earlier content.",
            "NEW_IN_SOURCE": "New source objects appeared during the move and were left in place.",
            "parent_marker_failed": "The move completed, but the source parent marker could not be created.",
            "CLEANUP_CHANGED": "The destination changed and was left in place.",
            "BODY_TOO_LARGE": "The JSON body exceeds 256 KiB.",
            "AccessDenied": "Access denied by the storage for this S3 operation.",
            "NoSuchKey": "The storage object is no longer available.",
            "NoSuchBucket": "The storage bucket is no longer available.",
            "ExpiredToken": "Storage credentials expired and could not be refreshed.",
            "SlowDown": "Storage is throttling requests; try again later.",
            "STORAGE_ERROR": "The storage operation failed.",
            # A matching code in an arbitrary provider response is not a trusted message.
            "ENDPOINT_NOT_ALLOWED": str(endpoint_refusal) if endpoint_refusal else "The storage operation failed.",
        }
        if code not in messages and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.]{0,63}", code):
            code = "STORAGE_ERROR"
        super().__init__(code, messages.get(code, messages["STORAGE_ERROR"]), status)
        self.phase = phase
        self.key = key
        self.objects = objects

    def detail(self) -> dict:
        detail = {"code": self.code, "message": str(self), "phase": self.phase, "key": self.key}
        if self.objects is not None:
            detail["objects"] = self.objects
        return detail


def safe_move_error(error: Exception, phase: str, key: str | None = None) -> MoveError:
    """Classify without returning or logging a raw AWS message."""
    if isinstance(error, MoveError):
        return error
    if isinstance(error, ValueError) and str(error) in {"INVALID_NAME", "INVALID_KEY", "KEY_TOO_LONG"}:
        return MoveError(str(error), 400, phase)
    classified = classify_boto_error(error)
    if isinstance(classified, S3EndpointNotAllowedError):
        return MoveError(classified.code, classified.http_status, phase, key, endpoint_refusal=classified)
    return MoveError(classified.code, classified.http_status, phase, key)


class S3AccessDeniedError(S3OperationError):
    """S3 returned AccessDenied / Forbidden."""

    default_http_status: ClassVar[int] = 403


class S3NotFoundError(S3OperationError):
    """S3 returned NoSuchBucket / NoSuchKey / 404."""

    default_http_status: ClassVar[int] = 404


class S3NetworkError(S3OperationError):
    """Connect timeout, DNS failure, EndpointConnectionError."""

    default_http_status: ClassVar[int] = 502


class CredentialsExpiredError(S3OperationError):
    """STS / assume_role / refresh failure — re-auth required."""

    default_http_status: ClassVar[int] = 401


class S3ThrottledError(S3OperationError):
    """S3 is rate-limiting us — SlowDown / RequestLimitExceeded / 503."""

    default_http_status: ClassVar[int] = 503


class S3InvalidRequestError(S3OperationError):
    """The SDK refused the request parameters before sending (botocore ParamValidationError)."""

    default_http_status: ClassVar[int] = 400


class S3CustomerKeyRequiredError(S3OperationError):
    """The object is encrypted with a customer-provided key (SSE-C) this role doesn't send."""

    default_http_status: ClassVar[int] = 409


class RoleNotFoundError(ValueError):
    """The requested role does not exist in the configuration.

    Why this is not just a ValueError: validate_role_access() short-circuits for
    admins ("admins have access to all roles"), so for an admin an unknown role
    is NOT caught there — it surfaces later, when get_s3_client() fails to find
    it. That used to be a bare ValueError, which the MCP tools' exception ladder
    swallowed into a useless "INTERNAL_ERROR: Internal server error": the agent
    was told nothing, and the tool call was miscounted as a server fault. A
    non-admin asking for the same role got a proper ROLE_NOT_ALLOWED naming the
    roles it may use — so the answer depended on who was asking.

    Subclasses ValueError ON PURPOSE and nothing else: get_s3_client raises
    ValueError for a dozen unrelated config faults (missing endpoint_url, empty
    keys, unknown role type), and the web routes catch ValueError -> HTTP 400
    for all of them. Keeping ValueError in the bases means every existing web
    handler behaves exactly as before. The MCP tools name this class explicitly
    alongside PermissionError so an unknown role becomes ROLE_NOT_ALLOWED there
    — actionable for an agent — without a blanket `except ValueError` that would
    disguise real config errors as permission problems.
    """


# ----- Classifier ------------------------------------------------------------

# Boto error codes that map to S3ConfigError (admin needs to fix the role).
_CONFIG_ERROR_CODES = {
    "InvalidRegion",
    "InvalidLocationConstraint",
    "InvalidAccessKeyId",
    "InvalidArgument",
    "SignatureDoesNotMatch",
    "InvalidBucketName",
    "InvalidEndpoint",
    "AuthorizationHeaderMalformed",
}

# Codes that mean "not found".
_NOT_FOUND_CODES = {"NoSuchBucket", "NoSuchKey", "404"}

# Codes that mean "denied".
_ACCESS_DENIED_CODES = {"AccessDenied", "Forbidden", "AllAccessDisabled"}

# Codes that mean "auth/STS expiry — re-auth required".
_EXPIRED_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "TokenRefreshRequired",
    "RequestExpired",
}

# Codes that mean "slow down, you're being rate-limited".
_THROTTLED_CODES = {
    "SlowDown",
    "RequestLimitExceeded",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "ServiceUnavailable",
    "503",
}


# botocore errors raised from local configuration, never from a response body: their
# text is a fixed template plus local names (profile, region), safe to show.
_LOCAL_SDK_ERRORS = {
    "NoCredentialsError",
    "PartialCredentialsError",
    "NoRegionError",
    "ProfileNotFound",
    "UnauthorizedSSOTokenError",
    "SSOTokenLoadError",
}

# Network-layer errors carry no response; botocore's text embeds the full request URL
# (bucket, key and any endpoint path), so the message is rebuilt from the origin only.
_NETWORK_MESSAGES = {
    "EndpointConnectionError": "Could not connect to the storage endpoint",
    "ConnectTimeoutError": "Timed out connecting to the storage endpoint",
    "ReadTimeoutError": "Timed out waiting for the storage endpoint",
    "ConnectionClosedError": "The storage endpoint closed the connection",
    "DnsResolveError": "Could not resolve the storage endpoint host",
}

# AWS and MinIO answer a GET of an SSE-C object sent without its key with 400
# InvalidRequest and this fixed sentence; no dedicated error code exists.
_SSE_C_REQUIRED_PHRASE = "stored using a form of server side encryption"

UNREADABLE_RESPONSE_MESSAGE = "The storage endpoint returned a response ASM could not read."
UNEXPECTED_STORAGE_MESSAGE = "The storage operation failed unexpectedly; see the server logs."
INVALID_REQUEST_MESSAGE = "The storage request has a missing or invalid value (for example an empty object key)."
CUSTOMER_KEY_REQUIRED_MESSAGE = (
    "This object is encrypted with a customer-provided key (SSE-C) that this role doesn't have. "
    "Open it through the role that holds that key."
)


def _endpoint_origin(error: BaseException) -> str | None:
    """scheme://host[:port] of a botocore network error's endpoint, never its path or query."""
    kwargs = getattr(error, "kwargs", None)
    raw = kwargs.get("endpoint_url") if isinstance(kwargs, dict) else None
    if not isinstance(raw, str):
        return None
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def typed_storage_error(error: BaseException) -> S3OperationError | None:
    """Recover an existing ASM error, including one wrapped by botocore's HTTP session."""
    if isinstance(error, S3OperationError):
        return error
    if isinstance(error, HTTPClientError) and isinstance(inner := error.kwargs.get("error"), S3OperationError):
        return inner
    return None


def classify_boto_error(error: BaseException) -> S3OperationError:
    """Convert a boto / arbitrary exception into the right typed S3 error.

    The one home for S3 error classification: the Storage service translates every raw
    SDK error through it, so the web routes and the MCP tools answer the same failure
    with the same typed error.

    Inspects ClientError's `Error.Code` and `ResponseMetadata.HTTPStatusCode`
    when available. Falls back to checking exception class name for the
    botocore-side errors (EndpointConnectionError etc) which don't carry
    response dicts.

    Classifies by bucket in order: expired tokens, access denied, not found,
    config errors, then throttling (code in _THROTTLED_CODES or HTTP 503).
    The specific-code buckets are checked before the generic 503 catch-all,
    ensuring that e.g. an AccessDenied response with HTTP 503 still classifies
    as S3AccessDeniedError, not S3ThrottledError.

    The message of an error without a parsed S3 error response is never ``str(error)``:
    a response parser error embeds the raw body of whatever the endpoint returned (a
    role's ``endpoint_url`` may point anywhere), and other exceptions may carry anything.
    Those get a fixed message and only their class name is logged.
    """
    if (typed := typed_storage_error(error)) is not None:
        return typed

    error_type = type(error).__name__

    # Network-layer errors don't have response dicts; classify by class name.
    if error_type in _NETWORK_MESSAGES:
        origin = _endpoint_origin(error)
        message = _NETWORK_MESSAGES[error_type] + (f" ({origin})" if origin else "")
        return S3NetworkError(code=error_type, message=message)

    if error_type == "ParamValidationError":
        return S3InvalidRequestError("InvalidRequest", INVALID_REQUEST_MESSAGE)

    if error_type in _LOCAL_SDK_ERRORS:
        return S3ConfigError(error_type, str(error) or error_type)

    # ClientError with response dict.
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        err_dict = response.get("Error", {}) if isinstance(response.get("Error"), dict) else {}
        code = str(err_dict.get("Code") or "Unknown")
        # Second line of defence after the client's after-call scrub: no KMS ARN in any detail.
        message = storage.redact_kms_key_ids(str(err_dict.get("Message") or str(error) or "S3 error"))
        http_status = 500
        meta = response.get("ResponseMetadata", {})
        if isinstance(meta, dict):
            try:
                http_status = int(meta.get("HTTPStatusCode") or 500)
            except (ValueError, TypeError):
                http_status = 500

        if code in _EXPIRED_CODES:
            return CredentialsExpiredError(code, message)
        if code in _ACCESS_DENIED_CODES:
            return S3AccessDeniedError(code, message)
        if code in _NOT_FOUND_CODES:
            return S3NotFoundError(code, message)
        if code in _CONFIG_ERROR_CODES:
            return S3ConfigError(code, message)
        if code == "InvalidRequest" and _SSE_C_REQUIRED_PHRASE in message.lower():
            return S3CustomerKeyRequiredError("SSE_C_KEY_REQUIRED", CUSTOMER_KEY_REQUIRED_MESSAGE)
        # A 503 is throttling even when the code is unfamiliar (S3-compatible
        # providers invent their own). Check the code set first so a 400
        # `Throttling` is still caught.
        if code in _THROTTLED_CODES or http_status == 503:
            return S3ThrottledError(code, message)

        # Unknown code: keep the boto status if it's a real HTTP code, else 500.
        return S3OperationError(code, message, http_status=http_status if http_status >= 400 else 500)

    if isinstance(error, ResponseParserError):
        # The text carries the raw response body: log the class only.
        logger.warning("Storage endpoint response could not be parsed", extra={"error_type": error_type})
        return S3OperationError("UnreadableResponse", UNREADABLE_RESPONSE_MESSAGE, http_status=502)

    # Arbitrary Exception — last resort.
    logger.warning("Unclassified storage error", extra={"error_type": error_type})
    return S3OperationError("Unknown", UNEXPECTED_STORAGE_MESSAGE)


# ----- Metric label taxonomy -------------------------------------------------

# Exact-type lookup, not isinstance: every entry is a direct subclass of
# S3OperationError, so an unmapped subclass correctly falls through to "other"
# rather than silently inheriting a parent's label.
_METRIC_LABEL_BY_TYPE: dict[type, str] = {
    S3AccessDeniedError: "access_denied",
    S3NotFoundError: "not_found",
    CredentialsExpiredError: "credentials_expired",
    S3NetworkError: "network_error",
    S3ConfigError: "config_error",
    S3ThrottledError: "throttled",
}


def error_code_label(error: BaseException) -> str:
    """Map any exception to a bounded `error_code` metric label.

    The returned value is one of a fixed set — never a raw boto code, whose
    cardinality is unbounded. `"none"` is NOT produced here; it is the success
    path's label.
    """
    typed = classify_boto_error(error)
    return _METRIC_LABEL_BY_TYPE.get(type(typed), "other")
