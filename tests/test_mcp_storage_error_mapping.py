"""MCP storage errors and per-call accounting, including partial successes."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from another_s3_manager import config, mcp_server, metrics, storage_service
from another_s3_manager.access import AccessDenied
from another_s3_manager.errors import (
    CredentialsExpiredError,
    MoveError,
    PartialDeleteError,
    RoleNotFoundError,
    RoleUnavailableError,
    S3AccessDeniedError,
    S3ConfigError,
    S3CustomerKeyRequiredError,
    S3InvalidRequestError,
    S3NetworkError,
    S3NotFoundError,
    S3OperationError,
    S3ThrottledError,
)
from another_s3_manager.mcp_errors import McpError, map_storage_error


class UnknownStorageError(S3OperationError):
    pass


@pytest.mark.parametrize(
    "error_type, code, rendered",
    [
        (S3AccessDeniedError, "S3_ACCESS_DENIED", "S3_ACCESS_DENIED: Failed."),
        (S3NotFoundError, "S3_NOT_FOUND", "S3_NOT_FOUND: Failed."),
        (CredentialsExpiredError, "CREDENTIALS_EXPIRED", "CREDENTIALS_EXPIRED: Failed."),
        (S3ConfigError, "S3_CONFIG_ERROR", "S3_CONFIG_ERROR: Failed."),
        (S3NetworkError, "S3_NETWORK_ERROR", "S3_NETWORK_ERROR: Failed."),
        (S3OperationError, "S3_OPERATION_ERROR", "S3_OPERATION_ERROR: Failed."),
        (S3ThrottledError, "S3_OPERATION_ERROR", "S3_OPERATION_ERROR: Failed."),
        (S3InvalidRequestError, "S3_OPERATION_ERROR", "S3_OPERATION_ERROR: Failed."),
        (S3CustomerKeyRequiredError, "S3_OPERATION_ERROR", "S3_OPERATION_ERROR: Failed."),
        (UnknownStorageError, "S3_OPERATION_ERROR", "S3_OPERATION_ERROR: Failed."),
    ],
)
def test_typed_storage_error_uses_type_and_preserves_service_code(error_type, code, rendered):
    mapped = map_storage_error(error_type("ServiceCode", "Failed."), tool="list_files")
    assert (mapped.code, mapped.message, mapped.details) == (code, "Failed.", {"boto_code": "ServiceCode"})
    assert str(mapped) == rendered


@pytest.mark.parametrize(
    "tool, error, code, message, details, rendered",
    [
        (
            "list_buckets",
            RoleNotFoundError("unknown bucket role"),
            "ROLE_NOT_ALLOWED",
            "unknown bucket role",
            {"role": "r", "allowed_roles": ["one", "two"]},
            "ROLE_NOT_ALLOWED: unknown bucket role. Roles you may use: one, two.",
        ),
        (
            "list_buckets",
            AccessDenied("bucket_not_allowed", "denied"),
            "ROLE_NOT_ALLOWED",
            "denied",
            {"role": "r", "allowed_roles": ["one", "two"]},
            "ROLE_NOT_ALLOWED: denied. Roles you may use: one, two.",
        ),
        (
            "read_file",
            PermissionError("denied"),
            "ROLE_NOT_ALLOWED",
            "denied",
            {"role": "r", "allowed_roles": ["one", "two"]},
            "ROLE_NOT_ALLOWED: denied. Roles you may use: one, two.",
        ),
        (
            "list_files",
            AccessDenied("bucket_not_allowed", "denied"),
            "BUCKET_NOT_ALLOWED",
            "denied",
            {"bucket": "src"},
            "BUCKET_NOT_ALLOWED: denied",
        ),
        (
            "delete_file",
            AccessDenied("DELETION_DISABLED", "revoked", {"count": 2}),
            "DELETION_DISABLED",
            "Deletion is disabled in server config. 2 object(s) were deleted before the change.",
            {"count": 2},
            "DELETION_DISABLED: Deletion is disabled in server config. 2 object(s) were deleted before the change.",
        ),
        (
            "copy_object",
            AccessDenied("DELETION_DISABLED", "revoked"),
            "DELETION_DISABLED",
            "Deletion is disabled in server config (delete_source requires it)",
            {"tool": "copy_object"},
            "DELETION_DISABLED: Deletion is disabled in server config (delete_source requires it)",
        ),
        (
            "copy_object",
            PermissionError("denied"),
            "ROLE_NOT_ALLOWED",
            "denied",
            {},
            "ROLE_NOT_ALLOWED: denied",
        ),
        (
            "copy_object",
            FileNotFoundError("Source vanished"),
            "FILE_NOT_FOUND",
            "Source vanished",
            {"bucket": "src", "path": "key"},
            "FILE_NOT_FOUND: Source vanished",
        ),
        (
            "read_file",
            FileNotFoundError("Source vanished"),
            "FILE_NOT_FOUND",
            "Object not found",
            {"bucket": "src", "path": "key"},
            "FILE_NOT_FOUND: Object not found",
        ),
        (
            "copy_object",
            MoveError("CONFLICT", 409),
            "CONFLICT",
            "The destination already exists.",
            {"http_status": 409},
            "CONFLICT: The destination already exists.",
        ),
        (
            "delete_file",
            MoveError("CONFLICT", 409, objects=0),
            "CONFLICT",
            "The destination already exists. 0 object(s) were deleted before the change.",
            {"http_status": 409, "count": 0},
            "CONFLICT: The destination already exists. 0 object(s) were deleted before the change.",
        ),
        (
            "upload_file",
            MoveError("CONFLICT", 409, objects=2),
            "CONFLICT",
            "The destination already exists.",
            {"http_status": 409},
            "CONFLICT: The destination already exists.",
        ),
        (
            "read_file",
            MoveError("CONFLICT", 409),
            "S3_OPERATION_ERROR",
            "The destination already exists.",
            {"boto_code": "CONFLICT"},
            "S3_OPERATION_ERROR: The destination already exists.",
        ),
        (
            "delete_file",
            PartialDeleteError(1, {"a": "Denied"}),
            "PARTIAL_DELETE",
            "Deleted 1 of 2 objects; 1 could not be deleted (first: a: Denied)",
            {"deleted": 1, "failed_count": 1},
            "PARTIAL_DELETE: Deleted 1 of 2 objects; 1 could not be deleted (first: a: Denied)",
        ),
        (
            "copy_object",
            PartialDeleteError(1, {"a": "Denied"}),
            "S3_OPERATION_ERROR",
            "Deleted 1 of 2 objects; 1 could not be deleted (first: a: Denied)",
            {"boto_code": "PARTIAL_DELETE"},
            "S3_OPERATION_ERROR: Deleted 1 of 2 objects; 1 could not be deleted (first: a: Denied)",
        ),
    ],
)
def test_tool_specific_storage_error(tool, error, code, message, details, rendered):
    mapped = map_storage_error(
        error, tool=tool, bucket="src", path="key", role="r", allowed_roles=["one", "two"], denials=Mock()
    )
    assert (mapped.code, mapped.message, mapped.details, str(mapped)) == (code, message, details, rendered)


@pytest.fixture
def authenticated(monkeypatch):
    token = SimpleNamespace(is_read_only=False, max_read_bytes=100)
    auth = AsyncMock(return_value=(token, {"username": "alice", "allowed_roles": ["r"]}))
    monkeypatch.setattr(mcp_server, "_get_current_request", object)
    monkeypatch.setattr(mcp_server, "authenticate_mcp_request", auth)
    monkeypatch.setattr(config, "load_config", lambda **kwargs: {})
    return auth


@pytest.mark.parametrize(
    "stage, error, code",
    [
        ("success", None, "none"),
        ("auth", McpError("INVALID_TOKEN", "Invalid token"), "INVALID_TOKEN"),
        ("storage", S3NotFoundError("NoSuchBucket", "missing"), "S3_NOT_FOUND"),
        ("storage", RuntimeError("private"), "INTERNAL_ERROR"),
        ("partial", None, "SOURCE_CHANGED"),
    ],
)
async def test_copy_records_one_outcome_and_duration(monkeypatch, authenticated, stage, error, code):
    calls, duration = Mock(), Mock()
    monkeypatch.setattr(mcp_server, "mcp_tool_calls_total", calls)
    monkeypatch.setattr(mcp_server, "mcp_tool_duration_seconds", duration)
    monkeypatch.setattr(metrics, "time", SimpleNamespace(perf_counter=Mock(side_effect=[10.0, 10.25])))
    if stage == "auth":
        authenticated.side_effect = error
    move = Mock(
        side_effect=error if stage == "storage" else None,
        return_value={
            "moved": stage == "success",
            "source_kept_reason": "SOURCE_CHANGED" if stage == "partial" else None,
        },
    )
    monkeypatch.setattr(storage_service, "move_object_for_role", move)
    call = mcp_server.copy_object("r", "src", "key", "dst", "other", delete_source=True)
    if error is None:
        result = await call
        assert result["source_kept_reason"] == ("SOURCE_CHANGED" if stage == "partial" else None)
    else:
        with pytest.raises(McpError) as caught:
            await call
        assert caught.value.code == code
        if stage == "auth":
            assert caught.value is error
            move.assert_not_called()
        if code == "INTERNAL_ERROR":
            assert caught.value.message == "Internal server error"
    calls.labels.assert_called_once_with(tool="copy_object", error_code=code)
    calls.labels.return_value.inc.assert_called_once_with()
    duration.labels.assert_called_once_with(tool="copy_object")
    duration.labels.return_value.observe.assert_called_once_with(0.25)


@pytest.mark.parametrize(
    "failure, head_code",
    [(FileNotFoundError("gone"), "FILE_NOT_FOUND"), (PermissionError("revoked"), "ROLE_NOT_ALLOWED")],
)
async def test_read_only_maps_local_refusals_at_head(monkeypatch, authenticated, failure, head_code):
    head = Mock(side_effect=failure)
    read = Mock(side_effect=failure)
    monkeypatch.setattr(storage_service, "head_object_for_role", head)
    monkeypatch.setattr(storage_service, "read_object_for_role", read)
    with pytest.raises(McpError) as caught:
        await mcp_server.read_file("r", "src", "file.txt")
    assert caught.value.code == head_code
    read.assert_not_called()

    head.side_effect = None
    head.return_value = 10
    with pytest.raises(McpError) as caught:
        await mcp_server.read_file("r", "src", "file.txt")
    read.assert_called_once()
    assert caught.value.code == "INTERNAL_ERROR"


@pytest.mark.parametrize(
    "failure, code",
    [
        (MoveError("ROLE_CHANGED", 409), "ROLE_CHANGED"),
        (MoveError("ACCESS_DENIED", 403), "ACCESS_DENIED"),
        (RoleUnavailableError("ROLE_OPERATOR_APPROVAL_REQUIRED"), "ROLE_OPERATOR_APPROVAL_REQUIRED"),
    ],
)
async def test_any_tool_names_a_refused_recheck(monkeypatch, authenticated, failure, code):
    monkeypatch.setattr(storage_service, "head_object_for_role", Mock(side_effect=failure))
    with pytest.raises(McpError) as caught:
        await mcp_server.read_file("r", "src", "file.txt")
    assert (caught.value.code, caught.value.message) == (code, str(failure))


async def test_read_maps_access_lost_after_head(monkeypatch, authenticated):
    denied = AccessDenied("bucket_not_allowed", "Access denied")
    monkeypatch.setattr(storage_service, "head_object_for_role", Mock(return_value=10))
    monkeypatch.setattr(storage_service, "read_object_for_role", Mock(side_effect=denied))
    with pytest.raises(McpError) as caught:
        await mcp_server.read_file("r", "src", "file.txt")
    assert caught.value.code == "BUCKET_NOT_ALLOWED"
