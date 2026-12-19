"""Behavioural proof that blocking boto3 calls no longer stall the event loop.

R001: every `*_for_role` helper in s3_client.py does synchronous, blocking
network I/O. Before this fix, most call sites (web routes AND MCP tools)
invoked them directly from `async def` handlers, so the WHOLE event loop
stalled for the duration of the call — every other request, from every other
user, waited.

Unit tests that merely assert `run_in_threadpool` was called are close to
worthless (they test the mock, not the behaviour). These tests instead fire a
slow S3 operation and, while it is in flight, prove a cheap, unrelated
operation still makes progress on the SAME event loop. That is only possible
if the slow operation actually yielded the loop (i.e. was offloaded to a
worker thread) instead of blocking it with a synchronous call.

No test here measures time. The fake S3 call finishes only after the other
operation has answered it, so a blocked loop can't look responsive and a slow
machine can't look blocked. If the call runs on the loop's own thread, the other
operation never runs and the bounded wait reports it.
"""

import asyncio
import threading
from unittest.mock import patch

import httpx
import pytest

from another_s3_manager import api_tokens as svc
from another_s3_manager.database import session_scope
from another_s3_manager.mcp_server import _current_request
from another_s3_manager.models import User, UserRole

# ---------------------------------------------------------------------------
# HTTP level: GET /api/buckets (slow, patched) vs. GET /health
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_buckets_offload_keeps_health_responsive(app_client, monkeypatch):
    """While list_buckets_for_role is "in flight", GET /health on the SAME event loop is answered.

    httpx.AsyncClient over ASGITransport (not starlette's TestClient) runs both requests as
    coroutines of this test's loop. ASGITransport never enters the lifespan, which FastMCP
    allows only once per process.

    The fake S3 call returns only after /health was answered. On UNFIXED code
    (list_buckets_for_role called directly, no run_in_threadpool) it holds the loop's own
    thread, /health can't be asked, and the bounded wait runs out.
    """
    import another_s3_manager.main as main

    in_flight = threading.Event()
    answered = threading.Event()
    answers: list[bool] = []

    def _slow_list_buckets(role, user_dict):
        in_flight.set()
        answers.append(answered.wait(timeout=10))
        return ["bucket-a"]

    monkeypatch.setattr(main, "list_buckets_for_role", _slow_list_buckets)

    transport = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        login_resp = await client.post("/api/login", data={"username": "admin", "password": "admin123"})
        assert login_resp.status_code == 200

        stop = asyncio.Event()

        async def ask_health():
            # Only a request sent after the S3 call began proves anything.
            while not stop.is_set() and not in_flight.is_set():
                await asyncio.sleep(0.01)
            response = await client.get("/health")
            answered.set()
            return response

        async def list_buckets():
            try:
                return await client.get("/api/buckets?role=Default")
            finally:
                stop.set()

        slow_resp, health_resp = await asyncio.gather(list_buckets(), ask_health())

    assert health_resp.status_code == 200
    assert slow_resp.status_code == 200
    assert slow_resp.json() == ["bucket-a"]
    assert answers == [True], "the event loop was blocked while the S3 call was in flight"


# ---------------------------------------------------------------------------
# MCP level: bucket_summary tool (slow, patched) vs. a ticker coroutine.
# bucket_summary is the tool that motivated this fix (up to ~50 sequential
# S3 calls under mcp_summary_max_keys).
# ---------------------------------------------------------------------------


@pytest.fixture
def alice_offload():
    """Insert alice with the 'Default' role; return (user_id, plaintext_token)."""
    with session_scope() as session:
        user = User(username="alice_offload", password_hash="x", is_admin=False)
        session.add(user)
        session.flush()
        role = UserRole(user_id=user.id, role_name="Default")
        session.add(role)
        session.flush()
        uid = user.id

    _, plaintext = svc.create_token(uid, "offload-test", is_read_only=False, max_read_bytes=10_485_760)
    return uid, plaintext


class _FakeRequest:
    def __init__(self, headers: dict):
        self.headers = headers


def _fake_request(plaintext: str) -> _FakeRequest:
    return _FakeRequest({"authorization": f"Bearer {plaintext}"})


@pytest.fixture
def tool_registry():
    from another_s3_manager.mcp_server import mcp

    return {tool.name: tool.fn for tool in mcp._tool_manager._tools.values()}


async def _call(tool_registry, name, request, **kwargs):
    token = _current_request.set(request)
    try:
        return await tool_registry[name](**kwargs)
    finally:
        _current_request.reset(token)


_FAKE_SUMMARY = {
    "bucket": "b",
    "path": "",
    "complete": True,
    "scanned_objects": 3,
    "scanned_bytes": 30,
    "scanned_bytes_human": "30 B",
    "total_objects": 3,
    "total_bytes": 30,
    "total_bytes_human": "30 B",
    "scan_stopped_at": None,
    "root_objects": 3,
    "prefixes": [],
    "prefix_count": 0,
    "prefix_list_complete": True,
    "prefixes_truncated": False,
    "extensions": [{"ext": "txt", "objects": 3, "bytes": 30}],
    "extension_count": 1,
    "extensions_truncated": False,
    "largest_objects": [],
    "oldest_modified": None,
    "newest_modified": None,
}


@pytest.mark.asyncio
async def test_bucket_summary_offload_does_not_stall_event_loop(alice_offload, tool_registry):
    """While bucket_summary's S3 walk is "in flight", another coroutine on the SAME event loop runs.

    Proved without a clock: the fake S3 call finishes only after that coroutine answers it. On
    UNFIXED code (summarize_bucket_for_role called directly, no run_in_threadpool) the call holds
    the loop's own thread, the coroutine can never answer, and the bounded wait runs out.
    """
    _, plaintext = alice_offload
    in_flight = threading.Event()
    answered = threading.Event()
    answers: list[bool] = []

    def _slow_summarize(*args, **kwargs):
        in_flight.set()
        answers.append(answered.wait(timeout=10))
        return dict(_FAKE_SUMMARY)

    stop = asyncio.Event()

    async def other_work() -> None:
        while not stop.is_set() and not in_flight.is_set():
            await asyncio.sleep(0.01)
        answered.set()

    async def run_summary():
        try:
            return await _call(tool_registry, "bucket_summary", _fake_request(plaintext), role="Default", bucket="b")
        finally:
            stop.set()

    with patch("another_s3_manager.s3_client.summarize_bucket_for_role", side_effect=_slow_summarize):
        result, _ = await asyncio.gather(run_summary(), other_work())

    assert result["scanned_objects"] == 3
    assert answers == [True], "the event loop was blocked while the S3 call was in flight"
