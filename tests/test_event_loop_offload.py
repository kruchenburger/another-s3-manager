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
import re
import threading
from contextlib import suppress
from unittest.mock import patch

import httpx
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import event

from another_s3_manager import api_tokens as svc
from another_s3_manager import users
from another_s3_manager.configuration import service
from another_s3_manager.database import get_engine, session_scope
from another_s3_manager.mcp_errors import McpError
from another_s3_manager.mcp_server import _current_request
from another_s3_manager.models import User, UserRole
from tests.configuration.stored_config import DatabaseStore
from tests.test_web_user_lifecycle import authenticate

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


# ---------------------------------------------------------------------------
# The configuration and the accounts: their database may be slow or away.
# ---------------------------------------------------------------------------

DEFAULT = {"name": "Default", "type": "default"}


@pytest.fixture
def stored(app_client, monkeypatch):
    """The settings are in the database, and no request reaches a storage."""
    import another_s3_manager.main as main
    from another_s3_manager import s3_client

    def no_storage(role=None):
        raise ValueError("no storage in this test")

    DatabaseStore(monkeypatch, {"roles": [DEFAULT]})
    monkeypatch.setattr(s3_client, "get_s3_client", no_storage)
    monkeypatch.setattr(main, "s3_generate_presigned_url_for_role", lambda *args, **kwargs: "https://storage.test/")
    return main


@pytest.fixture
def statements_on_the_loop():
    """Every SQL statement that a thread with a running event loop sends."""
    found = []

    def record(_connection, _cursor, statement, *_):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return
        found.append(statement)

    event.listen(get_engine(), "before_cursor_execute", record)
    yield found
    event.remove(get_engine(), "before_cursor_execute", record)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("GET", "/api/app-info"),
        ("GET", "/api/config"),
        ("POST", "/api/buckets/bucket/upload"),  # its guard asks for the size limit
        ("POST", "/mcp/"),  # its guard and the kill switch
    ],
)
async def test_health_answers_while_the_configuration_query_waits(stored, monkeypatch, method, url):
    read = service._read_generation
    in_flight, answered = threading.Event(), threading.Event()
    answers: list[bool] = []

    def paused(session):
        if not in_flight.is_set():
            in_flight.set()
            answers.append(answered.wait(timeout=10))
        return read(session)

    transport = httpx.ASGITransport(app=stored.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        login = await client.post("/api/login", data={"username": "admin", "password": "admin123"})
        assert login.status_code == 200
        monkeypatch.setattr(service, "_read_generation", paused)
        waiting = asyncio.create_task(client.request(method, url, **({"json": {}} if method == "POST" else {})))
        while not waiting.done() and not in_flight.is_set():
            await asyncio.sleep(0.01)
        health = await client.get("/health")
        answered.set()
        await waiting
    assert health.status_code == 200
    assert answers == [True], "the event loop was blocked while the configuration query waited"


# What a route needs to get past its own checks; every other one is asked with an empty JSON object.
_BODIES = {
    ("POST", "/api/login"): {"data": {"username": "admin", "password": "admin123"}},
    ("POST", "/api/config"): {"json": {"schema_version": 2, "roles": [DEFAULT]}},
    ("POST", "/api/buckets/{bucket_name}/upload"): {
        "data": {"key": "file", "role": "Default"},
        "files": {"file": ("file", b"abc")},
    },
    ("POST", "/api/buckets/{bucket_name}/folders"): {"json": {"path": "folder"}},
    ("POST", "/api/admin/users"): {"data": {"username": "new", "password": "Example-pass-1"}},
    ("PUT", "/api/admin/users/{username}"): {"data": {"allowed_roles": "Default"}},
    ("PUT", "/api/admin/users/{username}/password"): {"json": {"password": "Example-pass-1"}},
    ("PUT", "/api/me/default-role"): {"json": {"role": "Default"}},
    ("PUT", "/api/user/theme"): {"json": {"theme": "dark"}},
    ("POST", "/api/me/tokens"): {"json": {"name": "token"}},
    ("POST", "/api/admin/users/by-id/{user_id}/sso-link"): {"json": {"mode": "pending"}},
    ("POST", "/oauth/token"): {"data": {"grant_type": "refresh_token"}},
}


def test_no_route_reads_the_database_on_the_event_loop(stored, statements_on_the_loop):
    client = TestClient(stored.app, raise_server_exceptions=False)
    boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
    params = {"role": "Default", "path": "file", "client_load": "1", "expires_in": "7200"}
    asked = {}
    for route in stored.app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(route.methods):
            headers = authenticate(client, boss)
            url = re.sub(r"\{[^}]+\}", "1", route.path)
            body = _BODIES.get((method, route.path), {} if method == "GET" else {"json": {}})
            client.request(method, url, params=params, headers=headers, follow_redirects=False, **body)
            if statements_on_the_loop:
                asked[method, route.path] = list(statements_on_the_loop)
                statements_on_the_loop.clear()
    assert asked == {}


@pytest.mark.asyncio
async def test_no_mcp_tool_reads_the_database_on_the_event_loop(
    stored, alice_offload, tool_registry, statements_on_the_loop
):
    request = _fake_request(alice_offload[1])
    place = {"role": "Default", "bucket": "bucket"}
    arguments = {
        "list_roles": {},
        "list_buckets": {"role": "Default"},
        "bucket_summary": place,
        "list_files": place,
        "upload_file": {**place, "path": "file", "content_base64": "YWJj"},
        "copy_object": {
            "role": "Default",
            "source_bucket": "bucket",
            "source_path": "file",
            "dest_bucket": "bucket",
            "dest_path": "copy",
        },
    }
    for name in tool_registry:
        statements_on_the_loop.clear()
        with suppress(McpError):
            await _call(tool_registry, name, request, **arguments.get(name, {**place, "path": "file"}))
        assert statements_on_the_loop == [], name
