"""MCP OAuth over HTTP (1.8.0): metadata, the authorize door, the consent API, the token and
revocation endpoints, and the /mcp 401 challenge. Thin-adapter checks through the real app."""

import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from another_s3_manager import access, config, users

PUBLIC = "https://asm.example.com"
CLIENT = "adm_cli"
REDIRECT = "http://127.0.0.1:33418/callback"
VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
MCP_HEADERS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
LIST_ROLES = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_roles", "arguments": {}}}
PRM_URL = PUBLIC + "/.well-known/oauth-protected-resource/mcp"


def _write_config(public=PUBLIC, **section):
    from another_s3_manager.constants import CONFIG_FILE

    oauth = {
        "enabled": True,
        "clients": [{"id": CLIENT, "name": "CLI", "redirect_uris": ["http://127.0.0.1/callback"]}],
        **section,
    }
    stored = {"roles": [{"name": "Default", "type": "default"}], "mcp_oauth": oauth}
    CONFIG_FILE.write_text(json.dumps(stored), encoding="utf-8")


@pytest.fixture
def client(monkeypatch):
    import importlib

    import another_s3_manager.main as main

    monkeypatch.setenv("PUBLIC_URL", PUBLIC)
    _write_config()
    importlib.reload(main)
    config.load_config(force_reload=True)
    return TestClient(main.app, raise_server_exceptions=False)


def _reconfigure(**section):
    _write_config(**section)
    config.load_config(force_reload=True)


def _signed_in(client, name="alice", *, admin=False):
    user = users.create_user(name, "hash", is_admin=admin, allowed_roles=["Default"], must_change_password=False)
    session = access.issue_session(access.principal_for(user["id"]), method="pwd", lifetime_minutes=60)
    client.cookies.set(_session_cookie_name(), session)
    return access.authenticate_session(session).to_user_dict()


def _session_cookie_name():
    from another_s3_manager import auth

    return auth.session_cookie_name()


def _authorize(client, **overrides):
    params = {
        "response_type": "code",
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "st",
        **overrides,
    }
    return client.get("/oauth/authorize", params=params, follow_redirects=False)


def _request_id(response):
    location = response.headers["location"]
    assert location.startswith("/oauth/consent#request=")
    return location.split("#request=", 1)[1]


def _connect(client, *, write=True):
    actor = _signed_in(client)
    request_id = _request_id(_authorize(client))
    decision = client.post(
        "/api/oauth/decision",
        headers={"X-CSRF-Token": actor["csrf_token"], "X-OAuth-Request": request_id},
        content=json.dumps({"approve": True, "allow_write": write}),
    )
    assert decision.status_code == 200, decision.text
    code = parse_qs(urlsplit(decision.json()["redirect"]).query)["code"][0]
    token = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": CLIENT,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )
    assert token.status_code == 200, token.text
    return token.json()


# --- discovery (3.1) -------------------------------------------------------------


@pytest.mark.parametrize("path", ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"])
def test_protected_resource_metadata(client, path):
    response = client.get(path, headers={"Host": "attacker.example"})
    assert response.status_code == 200
    body = response.json()
    # Every URL comes from PUBLIC_URL, never from the Host header (S15).
    assert body["resource"] == PUBLIC + "/mcp" and body["authorization_servers"] == [PUBLIC]
    assert body["scopes_supported"] == ["mcp:read", "mcp:write"]
    assert response.headers["access-control-allow-origin"] == "*"


def test_authorization_server_metadata(client):
    body = client.get("/.well-known/oauth-authorization-server").json()
    assert body["issuer"] == PUBLIC
    assert body["token_endpoint"] == PUBLIC + "/oauth/token"
    assert body["code_challenge_methods_supported"] == ["S256"]
    assert body["client_id_metadata_document_supported"] is True
    assert body["authorization_response_iss_parameter_supported"] is True


def test_unknown_metadata_suffix_is_404(client):
    assert client.get("/.well-known/oauth-authorization-server/elsewhere").status_code == 404
    assert client.get("/.well-known/oauth-protected-resource/other").status_code == 404


def test_every_oauth_path_is_404_when_off(client):
    _reconfigure(enabled=False)
    assert client.get("/.well-known/oauth-protected-resource").status_code == 404
    assert client.get("/.well-known/oauth-authorization-server").status_code == 404
    assert _authorize(client).status_code == 404


def test_every_oauth_path_is_404_when_mcp_is_off(client, monkeypatch):
    from another_s3_manager.constants import CONFIG_FILE

    stored = json.loads(CONFIG_FILE.read_text())
    CONFIG_FILE.write_text(json.dumps({**stored, "mcp_enabled": False}))
    config.load_config(force_reload=True)
    assert client.get("/.well-known/oauth-protected-resource").status_code == 404
    assert client.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": CLIENT}).status_code == 404


def test_metadata_under_a_base_path(monkeypatch):
    import importlib

    import another_s3_manager.main as main

    monkeypatch.setenv("BASE_PATH", "/teamx")
    monkeypatch.setenv("PUBLIC_URL", PUBLIC + "/teamx")
    config.reset_base_path_cache()
    _write_config()
    importlib.reload(main)
    config.load_config(force_reload=True)
    client = TestClient(main.app, raise_server_exceptions=False)
    # The host-root forms carry the base path in the suffix (RFC 8414 / RFC 9728).
    root_as = client.get("/.well-known/oauth-authorization-server/teamx")
    assert root_as.status_code == 200 and root_as.json()["issuer"] == PUBLIC + "/teamx"
    root_prm = client.get("/.well-known/oauth-protected-resource/teamx/mcp")
    assert root_prm.status_code == 200 and root_prm.json()["resource"] == PUBLIC + "/teamx/mcp"
    assert client.get("/teamx/.well-known/oauth-protected-resource/mcp").status_code == 200
    assert access.mcp_oauth_root_paths(config.load_config()) == (
        "/.well-known/oauth-authorization-server/teamx",
        "/.well-known/oauth-protected-resource/teamx/mcp",
    )


# --- /mcp challenge (spec 4) ----------------------------------------------------------


def test_mcp_without_a_bearer_is_401_with_resource_metadata(client):
    response = client.post("/mcp", headers=MCP_HEADERS, json=LIST_ROLES)
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{PRM_URL}"' in challenge and 'scope="mcp:read mcp:write"' in challenge
    assert "error=" not in challenge


def test_mcp_with_a_bad_bearer_says_invalid_token(client):
    response = client.post("/mcp", headers={**MCP_HEADERS, "Authorization": "Bearer as3m_nope"}, json=LIST_ROLES)
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert "as3m_nope" not in response.text


def test_mcp_challenge_is_plain_bearer_when_oauth_is_off(client):
    _reconfigure(enabled=False)
    response = client.post("/mcp", headers=MCP_HEADERS, json=LIST_ROLES)
    assert response.status_code == 401 and response.headers["www-authenticate"] == "Bearer"


def test_pat_not_allowed_is_401(client, alice_with_token):
    _reconfigure(personal_tokens="off")
    response = client.post(
        "/mcp", headers={**MCP_HEADERS, "Authorization": f"Bearer {alice_with_token[1]}"}, json=LIST_ROLES
    )
    assert response.status_code == 401
    assert response.json()["code"] == access.PAT_NOT_ALLOWED
    assert f'resource_metadata="{PRM_URL}"' in response.headers["www-authenticate"]


def test_valid_pat_passes_the_challenge(client, alice_with_token):
    # The mount has no lifespan under TestClient, so a request that reaches the SDK is 500.
    response = client.post(
        "/mcp", headers={**MCP_HEADERS, "Authorization": f"Bearer {alice_with_token[1]}"}, json=LIST_ROLES
    )
    assert response.status_code == 500


def test_oauth_bearer_reaches_the_tools(client):
    """Over a real Streamable HTTP app wrapped like production: the tool sees the grant."""
    from another_s3_manager.mcp_server import _BearerChallengeMiddleware, _RequestCaptureMiddleware
    from tests.test_mcp_auth_per_request import _call_list_roles, _open_session, _roles
    from tests.test_mcp_protocol import _build_protocol_test_app

    tokens = _connect(client, write=False)
    bearer = {"Authorization": "Bearer " + tokens["access_token"]}
    app = _RequestCaptureMiddleware(_BearerChallengeMiddleware(_build_protocol_test_app().app))
    with TestClient(app) as mcp_client:
        session = _open_session(mcp_client, bearer)
        assert _roles(_call_list_roles(mcp_client, {**session, **bearer})) == ["Default"]
        refused = mcp_client.post("/", headers={**MCP_HEADERS, **session}, json=LIST_ROLES)
        assert refused.status_code == 401


# --- authorize door and consent API (3.2, 3.3) ---------------------------------------------


def test_authorize_binds_the_browser_and_keeps_the_id_out_of_the_path(client):
    response = _authorize(client)
    assert response.status_code == 302
    assert response.headers["cache-control"].startswith("no-store")
    cookie = response.headers["set-cookie"]
    assert "asm_oauth_req" in cookie and "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    request_id = _request_id(response)
    assert request_id not in cookie


def test_authorize_errors_go_to_the_error_page_without_echo(client):
    response = _authorize(client, redirect_uri="https://evil.example/<script>")
    assert response.status_code == 302
    assert response.headers["location"] == "/oauth/error?code=INVALID_REDIRECT_URI"
    assert "evil" not in response.text


def test_consent_api_needs_the_binding_cookie(client):
    actor = _signed_in(client)
    request_id = _request_id(_authorize(client))
    headers = {"X-CSRF-Token": actor["csrf_token"], "X-OAuth-Request": request_id}
    shown = client.get("/api/oauth/request", headers=headers)
    assert shown.status_code == 200 and shown.json()["client_name"] == "CLI"
    client.cookies.delete("asm_oauth_req")
    other = client.get("/api/oauth/request", headers=headers)
    assert other.status_code == 403 and other.json()["detail"]["code"] == "OAUTH_OTHER_BROWSER"


def test_consent_api_needs_csrf(client):
    _signed_in(client)
    request_id = _request_id(_authorize(client))
    assert client.get("/api/oauth/request", headers={"X-OAuth-Request": request_id}).status_code == 403


def test_decision_body_is_strict(client):
    actor = _signed_in(client)
    request_id = _request_id(_authorize(client))
    headers = {"X-CSRF-Token": actor["csrf_token"], "X-OAuth-Request": request_id}
    for body in ('{"approve": "yes"}', '{"approve": true, "extra": 1}', "[]", "nope"):
        response = client.post("/api/oauth/decision", headers=headers, content=body)
        assert response.status_code == 400 and response.json()["detail"]["code"] == "INVALID_BODY"


def test_spa_pages_under_oauth_are_served(client):
    # oauth/ is reserved except the two SPA pages (index.html may be absent in tests).
    for path in ("/oauth/consent", "/oauth/error"):
        response = client.get(path)
        assert response.status_code == 200 or response.json()["detail"] == "React SPA not built yet"
    assert client.get("/oauth/anything").json()["detail"] == "Not found"
    assert client.get("/.well-known/unknown").json()["detail"] == "Not found"


# --- token and revocation endpoints (3.6, RFC 7009) ----------------------------------------


def test_token_endpoint_answers_rfc_errors_without_caching(client):
    response = client.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": CLIENT, "code": "x"})
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"
    assert response.headers["cache-control"] == "no-store" and response.headers["pragma"] == "no-cache"


def test_token_endpoint_refuses_json_and_repeated_parameters(client):
    assert client.post("/oauth/token", json={"grant_type": "x"}).json()["error"] == "invalid_request"
    body = "grant_type=refresh_token&client_id=adm_cli&client_id=adm_cli"
    response = client.post("/oauth/token", content=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert response.json()["error"] == "invalid_request"


def test_token_preflight_allows_any_origin(client):
    response = client.options("/oauth/token")
    assert response.status_code == 204 and response.headers["access-control-allow-origin"] == "*"


def test_full_flow_and_revocation_over_http(client):
    tokens = _connect(client)
    refreshed = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": CLIENT},
    )
    assert refreshed.status_code == 200
    new = refreshed.json()
    assert client.post("/oauth/revoke", data={"token": new["refresh_token"]}).status_code == 200
    response = client.post("/mcp", headers={**MCP_HEADERS, "Authorization": "Bearer " + new["access_token"]})
    assert response.status_code == 401


def test_connected_apps_api(client):
    _connect(client)
    actor = access.authenticate_session(client.cookies.get(_session_cookie_name())).to_user_dict()
    apps = client.get("/api/me/connected-apps").json()["apps"]
    assert [app["client_name"] for app in apps] == ["CLI"]
    response = client.delete(f"/api/me/connected-apps/{apps[0]['id']}", headers={"X-CSRF-Token": actor["csrf_token"]})
    assert response.status_code == 200
    assert client.get("/api/me/connected-apps").json()["apps"][0]["revoked_reason"] == "disconnected"


# --- write gate wording for OAuth apps (4.3) ------------------------------------------------


def test_read_only_grant_has_its_own_refusal():
    from another_s3_manager.access.oauth.grants import GrantToken
    from another_s3_manager.mcp_errors import READ_ONLY_GRANT_MESSAGE, McpError
    from another_s3_manager.mcp_server import assert_write_allowed

    with pytest.raises(McpError) as oauth:
        assert_write_allowed(GrantToken(1, True), "upload_file", {})
    assert (oauth.value.code, oauth.value.message) == ("READ_ONLY_GRANT", READ_ONLY_GRANT_MESSAGE)

    class Pat:
        is_read_only = True

    with pytest.raises(McpError) as pat:
        assert_write_allowed(Pat(), "upload_file", {})
    assert pat.value.code != "READ_ONLY_GRANT"


def test_read_only_grant_cannot_upload_over_the_transport(client, monkeypatch):
    from another_s3_manager import mcp_server
    from another_s3_manager.mcp_server import _BearerChallengeMiddleware, _RequestCaptureMiddleware
    from tests.test_mcp_auth_per_request import _open_session
    from tests.test_mcp_protocol import _build_protocol_test_app, _parse_sse_json

    def no_storage(*args, **kwargs):
        raise AssertionError("storage was reached")

    for name in dir(mcp_server):
        if name.startswith(("upload_object", "put_object")):
            monkeypatch.setattr(mcp_server, name, no_storage)
    tokens = _connect(client, write=False)
    bearer = {"Authorization": "Bearer " + tokens["access_token"]}
    upload = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "upload_file",
            "arguments": {"role": "Default", "bucket": "b", "path": "x.txt", "content_base64": "aGk="},
        },
    }
    app = _RequestCaptureMiddleware(_BearerChallengeMiddleware(_build_protocol_test_app().app))
    with TestClient(app) as mcp_client:
        session = _open_session(mcp_client, bearer)
        response = mcp_client.post("/", headers={**MCP_HEADERS, **session, **bearer}, json=upload)
    result = _parse_sse_json(response.text)["result"]
    assert result["isError"] is True
    assert "READ_ONLY_GRANT" in result["content"][0]["text"]


def test_a_newer_authorize_overwrites_the_binding(client):
    actor = _signed_in(client)
    first = _request_id(_authorize(client))
    second = _request_id(_authorize(client))
    old = client.get("/api/oauth/request", headers={"X-CSRF-Token": actor["csrf_token"], "X-OAuth-Request": first})
    assert old.status_code == 403 and old.json()["detail"]["code"] == "OAUTH_OTHER_BROWSER"
    new = client.get("/api/oauth/request", headers={"X-CSRF-Token": actor["csrf_token"], "X-OAuth-Request": second})
    assert new.status_code == 200
