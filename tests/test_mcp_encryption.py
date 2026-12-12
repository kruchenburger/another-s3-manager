"""Thin MCP adapter checks for role encryption (ASM-85, spec 2.5, 2.6)."""

import base64
import json

import pytest

from another_s3_manager import s3_client
from another_s3_manager.mcp_server import McpError
from tests.test_mcp_tools import _call, _fake_request, alice_user, tool_registry  # noqa: F401

KEY = "0123456789abcdef0123456789abcdef"


def write_role(fields):
    from another_s3_manager import config

    role = {"name": "Default", "type": "default", **fields}
    config.CONFIG_FILE.write_text(json.dumps({"roles": [role]}), encoding="utf-8")
    config.load_config(force_reload=True)


@pytest.mark.asyncio
async def test_presigned_url_sse_c_error_code(alice_user, tool_registry, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ASM_SSE_KEY_DEFAULT", KEY)
    write_role({"sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_DEFAULT"})
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry, "presigned_url", _fake_request(alice_user[1]), role="Default", bucket="enc-bucket", path="k"
        )
    assert caught.value.code == "PRESIGN_UNAVAILABLE"
    assert caught.value.message == (
        "Temporary links aren't available for role 'Default': its objects are encrypted with a customer key (SSE-C)."
    )
    assert caught.value.details == {"role": "Default"}


@pytest.mark.asyncio
async def test_upload_file_encrypted(alice_user, tool_registry, moto_s3, monkeypatch):  # noqa: F811
    write_role({"sse_type": "SSE-S3"})
    moto_s3.create_bucket(Bucket="enc-bucket")
    sent = []
    s3_client.get_s3_client("Default").meta.events.register(
        "request-created.s3.PutObject",
        lambda request, **kwargs: sent.append(request.headers.get("x-amz-server-side-encryption")),
    )
    await _call(
        tool_registry,
        "upload_file",
        _fake_request(alice_user[1]),
        role="Default",
        bucket="enc-bucket",
        path="agent.txt",
        content_base64=base64.b64encode(b"from an agent").decode(),
    )
    assert sent == ["AES256"]
    assert moto_s3.head_object(Bucket="enc-bucket", Key="agent.txt")["ServerSideEncryption"] == "AES256"
