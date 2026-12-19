"""An invalid config.json answers 503 with its reason on every adapter, never 400/500."""

import uuid
from types import SimpleNamespace

import pytest

from another_s3_manager import config
from another_s3_manager import move_jobs as moves

REASON_PREFIX = "Configuration is invalid and was not applied: "
MOVE_ITEM = {"items": [{"path": "a.txt", "kind": "file"}], "destination": "dest"}


@pytest.fixture
def reader(app_client):
    from another_s3_manager import users
    from tests.test_web_user_lifecycle import authenticate

    user = users.create_user("reader", "hash", allowed_roles=["Default"], must_change_password=False)
    headers = authenticate(app_client, user)
    config.load_config()
    yield user, headers
    moves.registry.jobs.clear()
    moves.registry.preflights.clear()


@pytest.mark.parametrize(
    "method,url,kwargs",
    [
        ("GET", "/api/buckets?role=Default", {}),
        ("GET", "/api/buckets/bucket-x/files?role=Default", {}),
        ("GET", "/api/buckets/bucket-x/files?role=Default&max_keys=10", {}),
        ("GET", "/api/buckets/bucket-x/files?role=Default&client_load=1", {}),
        (
            "POST",
            "/api/buckets/bucket-x/upload",
            {"files": {"file": ("a.txt", b"x")}, "data": {"key": "a.txt", "role": "Default"}},
        ),
        ("DELETE", "/api/buckets/bucket-x/files?path=a.txt&role=Default", {}),
        ("GET", "/api/buckets/bucket-x/download?path=a.txt&role=Default", {}),
        ("GET", "/api/buckets/bucket-x/presigned?path=a.txt&role=Default", {}),
        ("POST", "/api/buckets/bucket-x/move/preflight?role=Default", {"json": MOVE_ITEM}),
        (
            "POST",
            "/api/buckets/bucket-x/move?role=Default",
            {"json": {**MOVE_ITEM, "plan_fingerprint": "0" * 64, "operation_id": str(uuid.uuid4())}},
        ),
        ("GET", "/api/jobs/job-1", {}),
    ],
)
def test_storage_routes_answer_503_with_the_reason(app_client, reader, method, url, kwargs):
    user, headers = reader
    moves.registry.jobs["job-1"] = SimpleNamespace(
        id="job-1", owner=moves.owner_identity(user), role="Default", bucket="bucket-x", finished_at=None
    )
    config.CONFIG_FILE.write_text("{broken")

    response = app_client.request(method, url, headers=headers, **kwargs)

    assert response.status_code == 503, response.text
    detail = response.json()["detail"]["message"]
    assert detail.startswith(REASON_PREFIX)
    assert "line 1, column 2" in detail


def test_invalid_allowlist_blocks_listing_and_object_access(app_client, reader):
    _, headers = reader
    config.CONFIG_FILE.write_text('{"roles":[{"name":"Default","type":"default","allowed_buckets":"team-data"}]}')
    for url in ("/api/buckets?role=Default", "/api/buckets/data/files?role=Default"):
        response = app_client.get(url, headers=headers)
        assert response.status_code == 503, response.text
        detail = response.json()["detail"]["message"]
        assert detail.startswith(REASON_PREFIX)
        assert "Default" in detail and "allowed_buckets" in detail


@pytest.mark.parametrize(
    "content,reason",
    [
        ("{broken", "line 1, column 2"),
        ('{"roles":[{"name":"Default","type":"default","allowed_buckets":"team-data"}]}', "allowed_buckets"),
    ],
)
def test_mcp_request_answers_503_with_the_reason(app_client, alice_with_token, content, reason):
    _, plaintext = alice_with_token
    config.load_config()
    config.CONFIG_FILE.write_text(content)

    response = app_client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {plaintext}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_roles", "arguments": {}}},
    )

    assert response.status_code == 503, response.text
    detail = response.json()["detail"]["message"]
    assert detail.startswith(REASON_PREFIX)
    assert reason in detail
    assert plaintext not in response.text


@pytest.mark.asyncio
async def test_mcp_tool_reports_config_invalid_when_the_file_breaks_after_auth(alice_with_token, monkeypatch):
    from another_s3_manager import mcp_server

    _, plaintext = alice_with_token
    config.load_config()
    authenticate = mcp_server.authenticate_mcp_request

    async def authenticate_then_break(request):
        result = await authenticate(request)
        config.CONFIG_FILE.write_text("{broken")
        return result

    monkeypatch.setattr(mcp_server, "authenticate_mcp_request", authenticate_then_break)
    tool = mcp_server.mcp._tool_manager._tools["list_roles"].fn
    request = SimpleNamespace(headers={"authorization": f"Bearer {plaintext}"})
    token = mcp_server._current_request.set(request)
    try:
        with pytest.raises(mcp_server.McpError) as raised:
            await tool()
    finally:
        mcp_server._current_request.reset(token)

    assert raised.value.code == "CONFIG_INVALID"
    assert raised.value.message.startswith(REASON_PREFIX)
    assert str(raised.value).startswith("CONFIG_INVALID: " + REASON_PREFIX)
