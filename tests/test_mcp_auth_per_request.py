"""Every MCP message is authorized with the HTTP request that carried it (1.7.1).

Regression for the session-hijack bug: in the SDK's stateful mode the session task
is spawned inside the ``initialize`` request and inherits that request's
contextvars, so tool calls used to be authorized with the initialize request's
Authorization header. A known ``Mcp-Session-Id`` alone then acted as the session
creator, and a session opened without a token refused later calls carrying one.

The rule is checked over the real Streamable HTTP transport in both SDK modes:
production runs stateless, and the stateful run proves the per-message request
(not a contextvar captured at session start) is what tools authorize with.
"""

import json

import pytest
from starlette.testclient import TestClient

from tests.test_mcp_protocol import _build_protocol_test_app, _parse_sse_json

HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "test-client", "version": "0.0.1"},
    },
}
LIST_ROLES = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_roles", "arguments": {}}}

BOTH_MODES = pytest.mark.parametrize("stateless", [True, False], ids=["stateless", "stateful"])


@pytest.fixture
def bob_with_token():
    """A second token owner with no roles, so list_roles tells Bob ([]) from Alice (["Default"])."""
    from another_s3_manager import api_tokens as svc
    from another_s3_manager.database import session_scope
    from another_s3_manager.models import User

    with session_scope() as session:
        user = User(username="bob_proto", password_hash="x", is_admin=False)
        session.add(user)
        session.flush()
        uid = user.id

    _, plaintext = svc.create_token(uid, "proto-test-bob", is_read_only=False, max_read_bytes=10_485_760)
    return uid, plaintext


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _open_session(client: TestClient, extra_headers: dict) -> dict:
    """Run initialize + notifications/initialized; return the session headers a client would resend."""
    init = client.post("/", headers={**HEADERS, **extra_headers}, json=INITIALIZE)
    assert init.status_code == 200
    session = {"mcp-session-id": init.headers["mcp-session-id"]} if "mcp-session-id" in init.headers else {}
    notified = client.post(
        "/",
        headers={**HEADERS, **extra_headers, **session},
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notified.status_code == 202
    return session


def _call_list_roles(client: TestClient, headers: dict) -> dict:
    response = client.post("/", headers={**HEADERS, **headers}, json=LIST_ROLES)
    assert response.status_code == 200
    return _parse_sse_json(response.text)["result"]


def _roles(result: dict) -> list:
    assert result.get("isError") is not True, result
    return json.loads(result["content"][0]["text"])["roles"]


@BOTH_MODES
def test_call_without_bearer_in_an_existing_session_is_refused(alice_with_token, stateless):
    _, alice = alice_with_token
    with TestClient(_build_protocol_test_app(stateless=stateless)) as client:
        session = _open_session(client, _bearer(alice))
        if not stateless:
            assert session, "stateful mode must hand out a session id for this test to mean anything"

        result = _call_list_roles(client, session)

    assert result["isError"] is True
    assert "INVALID_TOKEN" in result["content"][0]["text"]


@BOTH_MODES
def test_valid_bearer_works_in_a_session_opened_without_one(alice_with_token, stateless):
    _, alice = alice_with_token
    with TestClient(_build_protocol_test_app(stateless=stateless)) as client:
        session = _open_session(client, {})

        result = _call_list_roles(client, {**session, **_bearer(alice)})

    assert _roles(result) == ["Default"]


@BOTH_MODES
def test_other_users_token_in_alices_session_acts_as_that_user(alice_with_token, bob_with_token, stateless):
    """No session-to-principal binding: the session id is not a credential, the bearer is."""
    _, alice = alice_with_token
    _, bob = bob_with_token
    with TestClient(_build_protocol_test_app(stateless=stateless)) as client:
        session = _open_session(client, _bearer(alice))

        as_bob = _call_list_roles(client, {**session, **_bearer(bob)})
        as_alice = _call_list_roles(client, {**session, **_bearer(alice)})

    assert _roles(as_bob) == []
    assert _roles(as_alice) == ["Default"]


def test_production_transport_is_stateless():
    from another_s3_manager.mcp_server import mcp

    assert mcp.settings.stateless_http is True


def test_stale_session_id_is_ignored_and_the_bearer_decides(alice_with_token):
    """A client resending a session id from before an upgrade is served by its bearer alone."""
    _, alice = alice_with_token
    stale = {"mcp-session-id": "0123456789abcdef0123456789abcdef"}
    with TestClient(_build_protocol_test_app()) as client:
        with_token = _call_list_roles(client, {**stale, **_bearer(alice)})
        without_token = _call_list_roles(client, stale)

    assert _roles(with_token) == ["Default"]
    assert without_token["isError"] is True
    assert "INVALID_TOKEN" in without_token["content"][0]["text"]


def test_stateless_transport_has_no_session_to_terminate(alice_with_token):
    """DELETE of a session answers 405 (no sessions exist); MCP clients treat that as done."""
    _, alice = alice_with_token
    stale = {"mcp-session-id": "0123456789abcdef0123456789abcdef"}
    with TestClient(_build_protocol_test_app()) as client:
        response = client.delete("/", headers={**HEADERS, **stale, **_bearer(alice)})

    assert response.status_code == 405
