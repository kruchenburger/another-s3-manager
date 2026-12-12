"""MCP sees s3manager environment roles through load_config(), with no MCP code change."""

import pytest

from another_s3_manager import api_tokens as svc
from another_s3_manager.database import session_scope
from another_s3_manager.mcp_server import McpError
from another_s3_manager.models import User, UserRole
from tests.test_mcp_unknown_role import _call, _fake_request

AWS = {"S3_1_NAME": "envaws", "S3_1_ACCESS_KEY_ID": "testing", "S3_1_SECRET_ACCESS_KEY": "aws-env-secret-1234"}


@pytest.fixture(scope="module")
def tool_registry():
    from another_s3_manager.mcp_server import mcp

    return {tool.name: tool.fn for tool in mcp._tool_manager._tools.values()}


@pytest.fixture
def env_user(monkeypatch):
    for key, value in AWS.items():
        monkeypatch.setenv(key, value)
    with session_scope() as session:
        user = User(username="env_mcp", password_hash="x", is_admin=False)
        session.add(user)
        session.flush()
        session.add(UserRole(user_id=user.id, role_name="envaws"))
        uid = user.id
    _, plaintext = svc.create_token(uid, "env-roles", is_read_only=False, max_read_bytes=1024)
    return plaintext


async def test_mcp_sees_env_role(env_user, tool_registry, moto_s3):
    moto_s3.create_bucket(Bucket="env-bucket")
    request = _fake_request(env_user)
    assert await _call(tool_registry, "list_roles", request) == {"roles": ["envaws"]}
    buckets = await _call(tool_registry, "list_buckets", request, role="envaws")
    assert "env-bucket" in str(buckets)


async def test_mcp_delete_denied_by_env_allow_delete(env_user, tool_registry, moto_s3, monkeypatch):
    monkeypatch.setenv("ALLOW_DELETE", "false")
    moto_s3.create_bucket(Bucket="env-bucket")
    moto_s3.put_object(Bucket="env-bucket", Key="keep.txt", Body=b"x")
    with pytest.raises(McpError) as caught:
        await _call(
            tool_registry, "delete_file", _fake_request(env_user), role="envaws", bucket="env-bucket", path="keep.txt"
        )
    assert caught.value.code == "DELETION_DISABLED_FOR_ROLE"
    assert moto_s3.get_object(Bucket="env-bucket", Key="keep.txt")["Body"].read() == b"x"
