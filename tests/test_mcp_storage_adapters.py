"""Thin MCP adapter tests: each tool calls the Storage rule and passes its result to S3.

The rules themselves are tested once in tests/storage/.
"""

from unittest.mock import Mock

import pytest

from another_s3_manager import config, storage, storage_service
from another_s3_manager.mcp_server import McpError
from tests.settings_store import save_config
from tests.test_mcp_tools import _call, _fake_request, alice_user, tool_registry  # noqa: F401


class _Stop(Exception):
    """Raised by a stubbed S3 helper once it has captured its arguments."""


def _stop_s3(monkeypatch, name, captured):
    def helper(*args, **kwargs):
        captured.append(args)
        raise _Stop()

    monkeypatch.setattr(f"another_s3_manager.s3_client.{name}", helper)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool,helper,kwargs,expected",
    [
        ("upload_file", "put_object_for_role", {"bucket": "b", "path": "k", "content_base64": "eA=="}, {2: "ruled/k"}),
        ("read_file", "head_object_for_role", {"bucket": "b", "path": "k"}, {2: "ruled/k"}),
        ("get_object_metadata", "get_object_metadata_for_role", {"bucket": "b", "path": "k"}, {2: "ruled/k"}),
        (
            "presigned_url",
            "generate_presigned_url_for_role",
            {"bucket": "b", "path": "k", "expires_in": 3600},
            {2: "ruled/k"},
        ),
        (
            "copy_object",
            "copy_object_for_role",
            {"source_bucket": "b", "source_path": "k", "dest_bucket": "b", "dest_path": "k2"},
            {2: "ruled/k", 4: "ruled/k2"},
        ),
    ],
)
async def test_mcp_tools_call_storage_object_key_strict(
    alice_user,  # noqa: F811
    tool_registry,  # noqa: F811
    monkeypatch,
    tool,
    helper,
    kwargs,
    expected,
):
    rule = Mock(side_effect=lambda raw, *, mode, allow_folder_key: f"ruled/{raw}")
    monkeypatch.setattr(storage, "object_key", rule)
    captured = []
    _stop_s3(monkeypatch, helper, captured)
    with pytest.raises(McpError):
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="Default", **kwargs)
    # Object tools never strip a folder slash (L4): the rule is asked to refuse it.
    assert {(call.kwargs["mode"], call.kwargs["allow_folder_key"]) for call in rule.call_args_list} == {
        ("strict", False)
    }
    assert {i: captured[0][i] for i in expected} == expected


@pytest.mark.asyncio
async def test_mcp_delete_calls_storage_delete_target(alice_user, tool_registry, monkeypatch):  # noqa: F811
    rule = Mock(return_value="ruled/dir/")
    monkeypatch.setattr(storage, "delete_target", rule)
    captured = []
    _stop_s3(monkeypatch, "delete_object_for_role", captured)
    with pytest.raises(McpError):
        await _call(tool_registry, "delete_file", _fake_request(alice_user[1]), role="Default", bucket="b", path="dir/")
    rule.assert_called_once_with("dir/", mode="strict")
    assert captured[0][2] == "ruled/dir/"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool,helper,kwargs,expected",
    [
        # The recursive listing and the summary add the single trailing-slash rule (folder_prefix).
        ("list_files", "list_objects_recursive_for_role", {"recursive": True}, "ruled/"),
        ("list_files", "list_objects_for_role", {"recursive": False}, "ruled"),
        ("bucket_summary", "summarize_bucket_for_role", {}, "ruled/"),
    ],
)
async def test_mcp_listing_calls_storage_folder_rules(
    alice_user,  # noqa: F811
    tool_registry,  # noqa: F811
    monkeypatch,
    tool,
    helper,
    kwargs,
    expected,
):
    folder = Mock(return_value="ruled")
    monkeypatch.setattr(storage, "folder_path", folder)
    captured = []
    _stop_s3(monkeypatch, helper, captured)
    with pytest.raises(McpError):
        await _call(
            tool_registry, tool, _fake_request(alice_user[1]), role="Default", bucket="b", path="docs/", **kwargs
        )
    folder.assert_called_once_with("docs/", mode="strict")
    assert captured[0][2] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("key, expected", [("docs/readme.Md", "inline"), ("docs/report.pdf", None)])
async def test_mcp_upload_disposition(alice_user, tool_registry, moto_s3, mocker, key, expected):  # noqa: F811
    cfg = config.load_config()
    cfg["upload_inline_extensions"] = ["md"]
    save_config(cfg)
    moto_s3.create_bucket(Bucket="bucket")
    rule = mocker.spy(storage, "upload_content_disposition")
    put = mocker.spy(storage_service, "put_object_for_role")

    result = await _call(
        tool_registry,
        "upload_file",
        _fake_request(alice_user[1]),
        role="Default",
        bucket="bucket",
        path=f" {key} ",
        content_base64="eA==",
    )

    assert result["ok"]
    rule.assert_called_once_with(key, ["md"])
    assert put.call_args.kwargs["content_disposition"] == expected
    assert moto_s3.head_object(Bucket="bucket", Key=key).get("ContentDisposition") == expected


@pytest.mark.asyncio
async def test_mcp_upload_maps_upload_too_large(alice_user, tool_registry, monkeypatch):  # noqa: F811
    rule = Mock(side_effect=storage.UploadTooLarge(3, 2))
    monkeypatch.setattr(storage, "check_upload_size", rule)
    put = Mock()
    monkeypatch.setattr("another_s3_manager.s3_client.put_object_for_role", put)
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry,
            "upload_file",
            _fake_request(alice_user[1]),
            role="Default",
            bucket="b",
            path="k",
            content_base64="eHh4",
        )
    limit = 100 * 1024 * 1024
    assert caught.value.code == "FILE_TOO_LARGE"
    assert caught.value.message == f"Upload of ~3 bytes exceeds the server's max_file_size limit of {limit}"
    assert caught.value.details == {
        "estimated_size": 3,
        "max_file_size": limit,
        "hint": "Reduce the file size, or ask the operator to raise max_file_size.",
    }
    rule.assert_called_once_with(3, limit)
    put.assert_not_called()


@pytest.mark.asyncio
async def test_mcp_presigned_uses_clamp_grant(alice_user, tool_registry, monkeypatch):  # noqa: F811
    rule = Mock(return_value=1234)
    monkeypatch.setattr(storage, "grant_presigned_ttl", rule)
    presign = Mock(return_value="https://example.com/x")
    monkeypatch.setattr("another_s3_manager.s3_client.generate_presigned_url_for_role", presign)
    result = await _call(
        tool_registry,
        "presigned_url",
        _fake_request(alice_user[1]),
        role="Default",
        bucket="b",
        path="k",
        expires_in=99,
    )
    rule.assert_called_once_with(99, default_ttl=3600, max_ttl=604800, out_of_range="clamp")
    assert presign.call_args.kwargs["expires_in"] == 1234
    assert result["expires_in"] == 1234


@pytest.mark.asyncio
async def test_mcp_read_file_calls_access_read_cap(alice_user, tool_registry, monkeypatch):  # noqa: F811
    from another_s3_manager import access

    cap = Mock(return_value=10)
    monkeypatch.setattr(access, "effective_read_cap", cap)
    monkeypatch.setattr("another_s3_manager.s3_client.head_object_for_role", Mock(return_value=11))
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, "read_file", _fake_request(alice_user[1]), role="Default", bucket="b", path="k")
    # The fixture token allows 10 MiB; the default instance cap is the Access ceiling.
    cap.assert_called_once_with(10_485_760, 10_485_760)
    assert caught.value.code == "FILE_TOO_LARGE"
    assert caught.value.details["max_read_bytes"] == 10


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "storage_code,message,mcp_code",
    [
        ("PATH_TRAVERSAL", "Invalid path: path traversal not allowed", "INVALID_PATH"),
        ("PATH_INVALID_CHARS", "Invalid path: contains invalid characters", "INVALID_PATH"),
        ("KEY_TOO_LONG", "Invalid path: key is longer than 1024 bytes", "KEY_TOO_LONG"),
    ],
)
async def test_mcp_maps_invalid_path_codes(alice_user, tool_registry, monkeypatch, storage_code, message, mcp_code):  # noqa: F811
    monkeypatch.setattr(storage, "object_key", Mock(side_effect=storage.InvalidPath(storage_code, message)))
    get_meta = Mock()
    monkeypatch.setattr("another_s3_manager.s3_client.get_object_metadata_for_role", get_meta)
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry, "get_object_metadata", _fake_request(alice_user[1]), role="Default", bucket="b", path="k"
        )
    assert (caught.value.code, caught.value.message) == (mcp_code, message)
    assert caught.value.details == {"tool": "get_object_metadata"}
    get_meta.assert_not_called()


@pytest.mark.asyncio
async def test_mcp_delete_maps_root_path(alice_user, tool_registry, monkeypatch):  # noqa: F811
    delete = Mock()
    monkeypatch.setattr("another_s3_manager.s3_client.delete_object_for_role", delete)
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, "delete_file", _fake_request(alice_user[1]), role="Default", bucket="b", path="  ")
    assert (caught.value.code, caught.value.message) == ("ROOT_PATH", "Cannot delete root path")
    delete.assert_not_called()


@pytest.mark.asyncio
async def test_mcp_presigned_default_and_ceiling_come_from_web_resolver(alice_user, tool_registry, monkeypatch):  # noqa: F811
    import another_s3_manager.config as config_mod

    original_load = config_mod.load_config

    def _hand_edited(force_reload=False):
        return {
            **original_load(force_reload=force_reload),
            "presigned_url_default_ttl": 900,
            "presigned_url_max_ttl": 9_999_999,
        }

    monkeypatch.setattr("another_s3_manager.mcp_server._config_module.load_config", _hand_edited)
    presign = Mock(return_value="https://example.com/x")
    monkeypatch.setattr("another_s3_manager.s3_client.generate_presigned_url_for_role", presign)
    omitted = await _call(
        tool_registry, "presigned_url", _fake_request(alice_user[1]), role="Default", bucket="b", path="k"
    )
    assert omitted["expires_in"] == 900
    huge = await _call(
        tool_registry,
        "presigned_url",
        _fake_request(alice_user[1]),
        role="Default",
        bucket="b",
        path="k",
        expires_in=9_999_999,
    )
    # The 7-day SigV4 ceiling applies to MCP too; out-of-range values are still clamped, not rejected.
    assert huge["expires_in"] == 604800
    assert [call.kwargs["expires_in"] for call in presign.call_args_list] == [900, 604800]


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/abs.txt", "a/../b.txt", "a\x01.txt"])
async def test_mcp_upload_refuses_web_invalid_keys(alice_user, tool_registry, monkeypatch, path):  # noqa: F811
    put = Mock()
    monkeypatch.setattr("another_s3_manager.s3_client.put_object_for_role", put)
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry,
            "upload_file",
            _fake_request(alice_user[1]),
            role="Default",
            bucket="b",
            path=path,
            content_base64="eA==",
        )
    assert caught.value.code == "INVALID_PATH"
    put.assert_not_called()


@pytest.mark.asyncio
async def test_mcp_maps_unknown_invalid_path_code_to_invalid_path(alice_user, tool_registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(storage, "object_key", Mock(side_effect=storage.InvalidPath("NEW_RULE", "Invalid path: new")))
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry, "get_object_metadata", _fake_request(alice_user[1]), role="Default", bucket="b", path="k"
        )
    assert (caught.value.code, caught.value.message) == ("INVALID_PATH", "Invalid path: new")


_FOLDER_KEY_MESSAGE = (
    'Invalid path: folder keys (ending in "/") are not supported here; '
    "use list_files to browse a folder or delete_file to delete one"
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool,kwargs",
    [
        ("read_file", {"bucket": "b", "path": "folder/"}),
        ("get_object_metadata", {"bucket": "b", "path": "folder/"}),
        ("presigned_url", {"bucket": "b", "path": "folder/ "}),
        ("upload_file", {"bucket": "b", "path": "folder/", "content_base64": "eA=="}),
        (
            "copy_object",
            {
                "source_bucket": "b",
                "source_path": "folder/",
                "dest_bucket": "b",
                "dest_path": "x",
                "delete_source": True,
            },
        ),
        ("copy_object", {"source_bucket": "b", "source_path": "x", "dest_bucket": "b", "dest_path": "folder/"}),
    ],
)
async def test_mcp_object_tools_refuse_folder_keys(alice_user, tool_registry, monkeypatch, tool, kwargs):  # noqa: F811
    s3_calls = []
    for helper in (
        "head_object_for_role",
        "get_object_metadata_for_role",
        "generate_presigned_url_for_role",
        "put_object_for_role",
        "copy_object_for_role",
        "delete_object_for_role",
    ):
        _stop_s3(monkeypatch, helper, s3_calls)
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="Default", **kwargs)
    assert (caught.value.code, caught.value.message) == ("INVALID_PATH", _FOLDER_KEY_MESSAGE)
    assert s3_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["list_files", "bucket_summary"])
@pytest.mark.parametrize("path", ["/", "/logs/"])
async def test_mcp_folder_tools_point_a_leading_slash_at_the_root(alice_user, tool_registry, monkeypatch, tool, path):  # noqa: F811
    s3_calls = []
    for helper in ("list_objects_for_role", "list_objects_recursive_for_role", "summarize_bucket_for_role"):
        _stop_s3(monkeypatch, helper, s3_calls)
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="Default", bucket="b", path=path)
    assert caught.value.code == "INVALID_PATH"
    assert 'use "" for the root itself' in caught.value.message
    assert s3_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("path,expected", [("a/ ", "a"), ("logs/\n", "logs"), ("dir/", "dir/")])
async def test_mcp_delete_folder_signal_is_the_last_character(alice_user, tool_registry, monkeypatch, path, expected):  # noqa: F811
    captured = []
    _stop_s3(monkeypatch, "delete_object_for_role", captured)
    with pytest.raises(McpError):
        await _call(tool_registry, "delete_file", _fake_request(alice_user[1]), role="Default", bucket="b", path=path)
    assert captured[0][2] == expected


# Storage error mapping (DDD audit H04/H05): the tools answer the Storage service's typed
# errors and Access's structured codes, never a raw boto error or the words in a message.
def _raise_in_s3_client(monkeypatch, name, error):
    def helper(*args, **kwargs):
        raise error

    monkeypatch.setattr(f"another_s3_manager.s3_client.{name}", helper)


@pytest.mark.asyncio
async def test_mcp_raw_no_such_bucket_is_s3_not_found(alice_user, tool_registry, monkeypatch):  # noqa: F811
    from botocore.exceptions import ClientError

    raw = ClientError(
        {"Error": {"Code": "NoSuchBucket", "Message": "Missing"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
        "ListObjectsV2",
    )
    _raise_in_s3_client(monkeypatch, "list_objects_for_role", raw)
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, "list_files", _fake_request(alice_user[1]), role="Default", bucket="gone", path="")
    assert caught.value.code == "S3_NOT_FOUND"
    assert caught.value.details["boto_code"] == "NoSuchBucket"


_GRANT_TOOLS = [
    ("list_files", "list_objects_for_role", {"bucket": "b", "path": ""}),
    ("bucket_summary", "summarize_bucket_for_role", {"bucket": "b"}),
    ("upload_file", "put_object_for_role", {"bucket": "b", "path": "k", "content_base64": "eA=="}),
    ("read_file", "head_object_for_role", {"bucket": "b", "path": "k"}),
    ("get_object_metadata", "get_object_metadata_for_role", {"bucket": "b", "path": "k"}),
    ("presigned_url", "generate_presigned_url_for_role", {"bucket": "b", "path": "k", "expires_in": 3600}),
    (
        "copy_object",
        "copy_object_for_role",
        {"source_bucket": "b", "source_path": "k", "dest_bucket": "b", "dest_path": "k2"},
    ),
    ("delete_file", "_validate_bucket_access", {"bucket": "b", "path": "k"}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,helper,kwargs", _GRANT_TOOLS)
async def test_mcp_unknown_role_named_like_a_bucket_is_role_not_allowed(
    alice_user,  # noqa: F811
    tool_registry,  # noqa: F811
    monkeypatch,
    tool,
    helper,
    kwargs,
):
    from another_s3_manager.errors import RoleNotFoundError

    _raise_in_s3_client(monkeypatch, helper, RoleNotFoundError("Role 'bucket-a' not found in configuration"))
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="bucket-a", **kwargs)
    assert caught.value.code == "ROLE_NOT_ALLOWED"


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,helper,kwargs", _GRANT_TOOLS)
async def test_mcp_bucket_refusal_is_read_from_the_access_code(
    alice_user,  # noqa: F811
    tool_registry,  # noqa: F811
    monkeypatch,
    tool,
    helper,
    kwargs,
):
    from another_s3_manager.access import AccessDenied

    _raise_in_s3_client(monkeypatch, helper, AccessDenied("bucket_not_allowed", "Not in this role's list."))
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="Default", **kwargs)
    assert caught.value.code == "BUCKET_NOT_ALLOWED"


@pytest.mark.asyncio
async def test_mcp_endpoint_refusal(alice_user, tool_registry, monkeypatch):  # noqa: F811
    from botocore.exceptions import HTTPClientError

    from another_s3_manager.errors import S3EndpointNotAllowedError

    failure = S3EndpointNotAllowedError("Storage endpoint refused by policy.")
    _raise_in_s3_client(monkeypatch, "list_objects_for_role", HTTPClientError(error=failure))
    with pytest.raises(McpError) as caught:
        await _call(tool_registry, "list_files", _fake_request(alice_user[1]), role="Default", bucket="b", path="")
    assert caught.value.code == "ENDPOINT_NOT_ALLOWED"
    assert caught.value.message == "Storage endpoint refused by policy."


@pytest.mark.asyncio
async def test_mcp_endpoint_partial_move_keeps_message_once(alice_user, tool_registry, monkeypatch):  # noqa: F811
    partial = {
        "ok": True,
        "copied": True,
        "moved": False,
        "source_kept_reason": "ENDPOINT_NOT_ALLOWED",
        "message": "Copied, source kept. Storage endpoint refused by policy.",
    }
    monkeypatch.setattr("another_s3_manager.s3_client.move_object_for_role", Mock(return_value=partial))
    result = await _call(
        tool_registry,
        "copy_object",
        _fake_request(alice_user[1]),
        role="Default",
        source_bucket="source",
        source_path="a",
        dest_bucket="dest",
        dest_path="b",
        delete_source=True,
    )
    assert result["copied"] is True and result["moved"] is False
    assert result["source_kept_reason"] == "ENDPOINT_NOT_ALLOWED"
    assert result["message"] == "Copied, source kept. Storage endpoint refused by policy."
