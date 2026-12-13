"""Storage service rule: no raw SDK error crosses the boundary to the web routes or MCP tools.

Every raw botocore error raised under ``storage_service`` is translated once by
``errors.classify_boto_error``; every other exception passes through unchanged. The adapters
are checked thinly in tests/test_web_storage_adapters.py and tests/test_mcp_storage_adapters.py.
"""

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, ParamValidationError
from botocore.parsers import ResponseParserError

from another_s3_manager import storage_service
from another_s3_manager.errors import (
    S3CustomerKeyRequiredError,
    S3InvalidRequestError,
    S3NetworkError,
    S3NotFoundError,
    S3OperationError,
)

SSE_C_MESSAGE = (
    "The object was stored using a form of Server Side Encryption. "
    "The correct parameters must be provided to retrieve the object."
)


def _client_error(code, message, status, operation="GetObject"):
    return ClientError(
        {"Error": {"Code": code, "Message": message}, "ResponseMetadata": {"HTTPStatusCode": status}}, operation
    )


def _raise_from_s3_client(monkeypatch, name, error):
    def helper(*args, **kwargs):
        raise error

    monkeypatch.setattr(f"another_s3_manager.s3_client.{name}", helper)


def test_storage_raw_no_such_bucket_becomes_typed_not_found(monkeypatch):
    raw = _client_error("NoSuchBucket", "The specified bucket does not exist", 404, "ListObjectsV2")
    _raise_from_s3_client(monkeypatch, "list_objects_for_role", raw)
    with pytest.raises(S3NotFoundError) as caught:
        storage_service.list_objects_for_role("Default", "gone", "", {})
    assert caught.value.code == "NoSuchBucket"
    assert caught.value.http_status == 404
    assert caught.value.__cause__ is raw


def test_storage_unparseable_response_never_reaches_the_caller(monkeypatch):
    body = 'b\'{"AccessKeyId":"ASIA-MARKER","SecretAccessKey":"SECRET-MARKER"}\''
    _raise_from_s3_client(
        monkeypatch, "list_buckets_for_role", ResponseParserError(f"Unable to parse response, invalid XML:\n{body}")
    )
    with pytest.raises(S3OperationError) as caught:
        storage_service.list_buckets_for_role("Default", {})
    assert "MARKER" not in str(caught.value)
    assert caught.value.code == "UnreadableResponse"
    assert caught.value.http_status == 502


def test_storage_param_validation_is_an_invalid_request(monkeypatch):
    raw = ParamValidationError(report="Invalid length for parameter Key, value: 0, valid min length: 1")
    _raise_from_s3_client(monkeypatch, "generate_presigned_url_for_role", raw)
    with pytest.raises(S3InvalidRequestError) as caught:
        storage_service.generate_presigned_url_for_role("Default", "bucket", "", {}, expires_in=60)
    assert caught.value.http_status == 400
    assert caught.value.code == "InvalidRequest"


def test_storage_sse_c_object_without_its_key_is_a_conflict(monkeypatch):
    _raise_from_s3_client(monkeypatch, "iter_object_for_role", _client_error("InvalidRequest", SSE_C_MESSAGE, 400))
    with pytest.raises(S3CustomerKeyRequiredError) as caught:
        storage_service.iter_object_for_role("Default", "bucket", "secret.bin", {})
    assert caught.value.http_status == 409
    assert caught.value.code == "SSE_C_KEY_REQUIRED"
    assert "customer-provided key" in str(caught.value)


def test_storage_network_error_names_only_the_endpoint_origin(monkeypatch):
    raw = EndpointConnectionError(endpoint_url="http://10.0.0.5:9000/latest/meta-data/bucket/key?x=1")
    _raise_from_s3_client(monkeypatch, "head_object_for_role", raw)
    with pytest.raises(S3NetworkError) as caught:
        storage_service.head_object_for_role("Default", "bucket", "key", {})
    assert "http://10.0.0.5:9000" in str(caught.value)
    assert "meta-data" not in str(caught.value)


@pytest.mark.parametrize(
    "error",
    [
        PermissionError("denied"),
        FileNotFoundError("missing"),
        ValueError("endpoint_url is required for s3_compatible type"),
        S3NotFoundError("NoSuchKey", "already typed"),
    ],
)
def test_storage_non_sdk_errors_pass_through_unchanged(monkeypatch, error):
    _raise_from_s3_client(monkeypatch, "read_object_for_role", error)
    with pytest.raises(type(error)) as caught:
        storage_service.read_object_for_role("Default", "bucket", "key", {})
    assert caught.value is error
