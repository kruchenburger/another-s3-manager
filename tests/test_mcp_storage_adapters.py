"""Thin MCP adapter tests: each tool calls the Storage rule and passes its result to S3.

The rules themselves are tested once in tests/storage/.
"""

from unittest.mock import Mock

import pytest

from another_s3_manager import storage
from another_s3_manager.mcp_server import McpError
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
async def test_mcp_tools_call_storage_object_key_lenient(
    alice_user,  # noqa: F811
    tool_registry,  # noqa: F811
    monkeypatch,
    tool,
    helper,
    kwargs,
    expected,
):
    rule = Mock(side_effect=lambda raw, *, mode: f"ruled/{raw}")
    monkeypatch.setattr(storage, "object_key", rule)
    captured = []
    _stop_s3(monkeypatch, helper, captured)
    with pytest.raises(McpError):
        await _call(tool_registry, tool, _fake_request(alice_user[1]), role="Default", **kwargs)
    assert {call.kwargs["mode"] for call in rule.call_args_list} == {"lenient"}
    assert {i: captured[0][i] for i in expected} == expected


@pytest.mark.asyncio
async def test_mcp_delete_calls_storage_delete_target(alice_user, tool_registry, monkeypatch):  # noqa: F811
    rule = Mock(return_value="ruled/dir/")
    monkeypatch.setattr(storage, "delete_target", rule)
    captured = []
    _stop_s3(monkeypatch, "delete_object_for_role", captured)
    with pytest.raises(McpError):
        await _call(tool_registry, "delete_file", _fake_request(alice_user[1]), role="Default", bucket="b", path="dir/")
    rule.assert_called_once_with("dir/", mode="lenient")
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
    folder.assert_called_once_with("docs/", mode="lenient")
    assert captured[0][2] == expected
