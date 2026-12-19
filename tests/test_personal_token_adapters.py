"""Thin adapter mappings for the personal-token policy (1.8.0); the rule is tested in tests/access."""

import json

import pytest

from another_s3_manager import access, api_tokens, config
from another_s3_manager.database import session_scope
from another_s3_manager.mcp_server import McpError, authenticate_mcp_request
from another_s3_manager.models import User
from tests.settings_store import save_config


class _FakeRequest:
    def __init__(self, headers: dict):
        self.headers = headers


def _set_policy(policy):
    current = config.load_config(force_reload=True)
    save_config({**current, "mcp_oauth": {"personal_tokens": policy}})


@pytest.mark.asyncio
async def test_mcp_answers_pat_not_allowed_with_the_sso_hint():
    with session_scope() as session:
        user = User(username="member_mcp", password_hash="x", is_admin=False)
        session.add(user)
        session.flush()
        user_id = user.id
    _, plaintext = api_tokens.create_token(user_id, "t", True, 1024)
    _set_policy("admins")
    with pytest.raises(McpError) as error:
        await authenticate_mcp_request(_FakeRequest({"authorization": "Bearer " + plaintext}))
    assert (error.value.code, error.value.message) == ("PAT_NOT_ALLOWED", access.PAT_NOT_ALLOWED_MESSAGE)


def test_web_create_answers_403(app_client):
    from another_s3_manager import users

    users.create_user("member", access.hash_password("Member-pass-1"), is_admin=False, must_change_password=False)
    response = app_client.post("/api/login", data={"username": "member", "password": "Member-pass-1"})
    assert response.status_code == 200
    csrf = app_client.get("/api/me").json()["csrf_token"]
    _set_policy("off")
    response = app_client.post(
        "/api/me/tokens", json={"name": "agent", "is_read_only": True}, headers={"X-CSRF-Token": csrf}
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Personal MCP tokens are turned off for this account in the server settings."


def test_bad_policy_answers_503_with_the_reason(app_client):
    """docs/mcp.md: a bad value keeps ASM running and answers 503 until config.json is fixed."""
    current = config.load_config(force_reload=True)
    config.CONFIG_FILE.write_text(json.dumps({**current, "mcp_oauth": {"personal_tokens": "nobody"}}))
    response = app_client.post("/api/login", data={"username": "admin", "password": "x"})
    assert response.status_code == 503, response.text
    assert "mcp_oauth.personal_tokens must be all, admins or off" in response.json()["detail"]["message"]


@pytest.mark.parametrize(
    ("policy", "is_admin", "allowed"),
    [("all", False, True), ("admins", False, False), ("admins", True, True), ("off", True, False)],
)
def test_me_reports_the_personal_token_rule_for_the_viewer(app_client, policy, is_admin, allowed):
    """The MCP tokens page shows its banner from /api/me; the rule itself is access.pat_allowed."""
    from another_s3_manager import users

    users.create_user("viewer", access.hash_password("Viewer-pass-1"), is_admin=is_admin, must_change_password=False)
    _set_policy(policy)
    response = app_client.post("/api/login", data={"username": "viewer", "password": "Viewer-pass-1"})
    assert response.status_code == 200
    assert app_client.get("/api/me").json()["mcp"] == {
        "enabled": True,
        "connect_apps": False,
        "personal_tokens": allowed,
    }


def test_me_reports_mcp_turned_off(app_client):
    from another_s3_manager import users

    users.create_user("viewer", access.hash_password("Viewer-pass-1"), is_admin=False, must_change_password=False)
    current = config.load_config(force_reload=True)
    save_config({**current, "mcp_enabled": False})
    response = app_client.post("/api/login", data={"username": "viewer", "password": "Viewer-pass-1"})
    assert response.status_code == 200, response.text
    mcp = app_client.get("/api/me").json()["mcp"]
    assert (mcp["enabled"], mcp["connect_apps"]) == (False, False)


def test_me_reports_how_the_session_signed_in(app_client):
    from another_s3_manager import users

    users.create_user("viewer", access.hash_password("Viewer-pass-1"), is_admin=False, must_change_password=False)
    response = app_client.post("/api/login", data={"username": "viewer", "password": "Viewer-pass-1"})
    assert response.status_code == 200
    assert app_client.get("/api/me").json()["session_amr"] == "pwd"
