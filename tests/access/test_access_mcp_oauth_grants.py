"""MCP OAuth flows through the Access API (1.8.0): consent, code, refresh, revocation and the
single validity check (spec 6.3, 6.4, 6.5)."""

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from another_s3_manager import access, config, users
from another_s3_manager.access.oauth import flow, grants, pending
from another_s3_manager.database import session_scope
from another_s3_manager.models import OAuthGrant, User

PUBLIC = "https://asm.example.com"
CLIENT = "adm_cli"
REDIRECT = "http://127.0.0.1:33418/callback"
VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
IP = "203.0.113.5"


def _configure(monkeypatch, **section):
    from another_s3_manager.constants import CONFIG_FILE

    monkeypatch.setenv("PUBLIC_URL", PUBLIC)
    oauth = {
        "enabled": True,
        "clients": [{"id": CLIENT, "name": "CLI", "redirect_uris": ["http://127.0.0.1/callback"]}],
        **section,
    }
    stored = {"roles": [{"name": "Default", "type": "default"}], "mcp_oauth": oauth}
    CONFIG_FILE.write_text(json.dumps(stored), encoding="utf-8")
    config.load_config(force_reload=True)


@pytest.fixture
def oauth_on(monkeypatch):
    _configure(monkeypatch)
    return monkeypatch


def _actor(name="alice", *, admin=False):
    user = users.create_user(name, "hash", is_admin=admin, allowed_roles=["Default"], must_change_password=False)
    session = access.issue_session(access.principal_for(user["id"]), method="pwd", lifetime_minutes=60)
    return access.authenticate_session(session).to_user_dict()


def _authorize(**overrides):
    params = {
        "response_type": "code",
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "st",
        "resource": PUBLIC + "/mcp",
        **overrides,
    }
    return access.start_authorization([(k, v) for k, v in params.items() if v is not None], IP)


def _code(actor, *, write=True):
    start = _authorize()
    redirect = access.decide_authorization(actor, start.request_id, start.binding, approve=True, allow_write=write)
    query = parse_qs(urlsplit(redirect).query)
    assert redirect.startswith("http://127.0.0.1:33418/callback?")
    assert query["state"] == ["st"] and query["iss"] == [PUBLIC]
    return query["code"][0]


def _exchange(code, **overrides):
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "code_verifier": VERIFIER,
        **overrides,
    }
    return access.exchange_token([(k, v) for k, v in form.items() if v is not None], IP)


def _refresh(refresh_token, **overrides):
    form = {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": CLIENT, **overrides}
    return access.exchange_token(list(form.items()), IP)


def _use(access_token):
    return access.authenticate_mcp_bearer("Bearer " + access_token, config.load_config)


def _refused(access_token):
    with pytest.raises(access.AuthenticationError) as error:
        _use(access_token)
    return error.value.code


def _grant_row():
    with session_scope() as session:
        row = session.execute(select(OAuthGrant)).scalars().one()
        return row.revoked_reason, row.scope


def _connected(actor, *, write=True):
    return _exchange(_code(actor, write=write))


def _token_error(call, *args, **kwargs):
    with pytest.raises(access.OAuthError) as error:
        call(*args, **kwargs)
    return error.value.code


# --- the happy path -----------------------------------------------------------


def test_code_exchange_and_use(oauth_on):
    actor = _actor()
    body = _connected(actor)
    assert body["token_type"] == "Bearer" and body["expires_in"] == 3600
    assert body["scope"] == "mcp:read mcp:write"
    assert body["access_token"].startswith("as3m_oat_") and body["refresh_token"].startswith("as3m_ort_")
    used = _use(body["access_token"])
    assert used.kind == "oauth" and used.principal.id == actor["id"] and used.token.is_read_only is False
    assert used.projected_roles == ["Default"]


def test_read_only_consent_projects_a_read_only_token(oauth_on):
    body = _connected(_actor(), write=False)
    assert body["scope"] == "mcp:read"
    assert _use(body["access_token"]).token.is_read_only is True


def test_deny_returns_access_denied_to_the_stored_redirect(oauth_on):
    start = _authorize()
    redirect = access.decide_authorization(_actor(), start.request_id, start.binding, approve=False, allow_write=False)
    assert parse_qs(urlsplit(redirect).query)["error"] == ["access_denied"]


# --- authorization request refusals (before any redirect) -----------------------


@pytest.mark.parametrize(
    "overrides,code",
    [
        ({"response_type": "token"}, "UNSUPPORTED_RESPONSE_TYPE"),
        ({"code_challenge_method": "plain"}, "INVALID_REQUEST"),
        ({"code_challenge": "short"}, "INVALID_REQUEST"),
        ({"scope": "admin"}, "INVALID_SCOPE"),
        ({"resource": "https://other.example.com/mcp"}, "INVALID_TARGET"),
        ({"client_id": "nope"}, "INVALID_CLIENT"),
        ({"client_id": "adm_unknown"}, "CLIENT_NOT_ALLOWED"),
        ({"client_id": "https://tool.example.org/client"}, "CLIENT_NOT_ALLOWED"),
        ({"redirect_uri": "http://127.0.0.1:1/elsewhere"}, "INVALID_REDIRECT_URI"),
        ({"redirect_uri": None}, "INVALID_REDIRECT_URI"),
        ({"state": "x" * 513}, "INVALID_REQUEST"),
    ],
)
def test_authorize_refusals(oauth_on, overrides, code):
    assert _token_error(_authorize, **overrides) == code


def test_resource_variants_are_accepted(oauth_on):
    for resource in (None, PUBLIC + "/mcp/", "HTTPS://ASM.example.com:443/mcp"):
        _authorize(resource=resource)


def test_repeated_parameter_is_refused(oauth_on):
    params = [("client_id", CLIENT), ("client_id", CLIENT), ("response_type", "code")]
    with pytest.raises(access.OAuthError) as error:
        access.start_authorization(params, IP)
    assert error.value.code == "INVALID_REQUEST"


def test_unavailable_when_off(monkeypatch):
    _configure(monkeypatch, enabled=False)
    assert _token_error(_authorize) == "OAUTH_UNAVAILABLE"


def test_cimd_client_is_resolved_and_unknown_clients_stay_loopback(monkeypatch):
    from another_s3_manager.access.oauth import cimd

    _configure(monkeypatch, clients_allowed="any")
    documents = {
        "https://claude.ai/client": {
            "client_id": "https://claude.ai/client",
            "client_name": "Claude",
            "redirect_uris": ["https://claude.ai/api/callback", "https://evil.example/cb"],
        },
        "https://tool.example.org/client": {
            "client_id": "https://tool.example.org/client",
            "redirect_uris": ["https://tool.example.org/cb", "http://127.0.0.1/cb"],
        },
    }
    monkeypatch.setattr(cimd, "_download", lambda url: documents[url])
    _authorize(client_id="https://claude.ai/client", redirect_uri="https://claude.ai/api/callback")
    assert (
        _token_error(_authorize, client_id="https://claude.ai/client", redirect_uri="https://evil.example/cb")
        == "INVALID_REDIRECT_URI"
    )
    _authorize(client_id="https://tool.example.org/client", redirect_uri="http://127.0.0.1:9/cb")
    assert (
        _token_error(
            _authorize, client_id="https://tool.example.org/client", redirect_uri="https://tool.example.org/cb"
        )
        == "INVALID_REDIRECT_URI"
    )


def test_cimd_document_with_another_client_id_is_refused(monkeypatch):
    from another_s3_manager.access.oauth import cimd

    _configure(monkeypatch)
    monkeypatch.setattr(
        cimd, "_download", lambda url: {"client_id": "https://claude.ai/x", "redirect_uris": [REDIRECT]}
    )
    assert _token_error(_authorize, client_id="https://claude.ai/client") == "CLIENT_DOCUMENT_UNAVAILABLE"


def test_untrusted_host_is_never_fetched_in_known_mode(oauth_on, monkeypatch):
    from another_s3_manager.access.oauth import cimd

    monkeypatch.setattr(cimd, "_download", lambda url: pytest.fail("fetched an untrusted host"))
    assert _token_error(_authorize, client_id="https://tool.example.org/client") == "CLIENT_NOT_ALLOWED"


# --- consent (3.3, 3.4) ----------------------------------------------------------


def test_consent_requires_the_same_browser_and_decides_once(oauth_on):
    actor = _actor()
    start = _authorize()
    assert _token_error(access.read_authorization_request, actor, start.request_id, "other") == "OAUTH_OTHER_BROWSER"
    shown = access.read_authorization_request(actor, start.request_id, start.binding)
    assert shown["client_name"] == "CLI" and shown["redirect_host"] == "loopback" and shown["allowed"] is True
    assert shown["access_days"] == 7  # the consent page states the hard lifetime (D2)
    access.decide_authorization(actor, start.request_id, start.binding, approve=False, allow_write=False)
    assert (
        _token_error(
            access.decide_authorization, actor, start.request_id, start.binding, approve=True, allow_write=True
        )
        == "OAUTH_REQUEST_DECIDED"
    )


def test_approve_needs_a_recent_sign_in_but_deny_does_not(oauth_on):
    actor = _actor()
    stale = {**actor, "session_iat": actor["session_iat"] - 16 * 60}
    start = _authorize()
    assert access.read_authorization_request(stale, start.request_id, start.binding)["needs_recent_sign_in"] is True
    assert (
        _token_error(
            access.decide_authorization, stale, start.request_id, start.binding, approve=True, allow_write=True
        )
        == "OAUTH_RECENT_SIGN_IN_REQUIRED"
    )
    # The request is not consumed: a fresh sign-in can still approve it.
    access.decide_authorization(actor, start.request_id, start.binding, approve=True, allow_write=True)


def test_admin_accounts_can_be_refused(monkeypatch):
    _configure(monkeypatch, allow_admin_accounts=False)
    admin = _actor("root", admin=True)
    start = _authorize()
    with pytest.raises(access.OAuthError) as error:
        access.decide_authorization(admin, start.request_id, start.binding, approve=True, allow_write=True)
    assert (error.value.code, error.value.reason) == ("OAUTH_NOT_ALLOWED", "ADMIN_NOT_ALLOWED")


def test_grant_limit(oauth_on, monkeypatch):
    monkeypatch.setattr(grants, "MAX_LIVE_GRANTS_PER_USER", 2)
    actor = _actor()
    _connected(actor)
    _connected(actor)
    start = _authorize()
    with pytest.raises(access.OAuthError) as error:
        access.decide_authorization(actor, start.request_id, start.binding, approve=True, allow_write=True)
    assert error.value.code == "OAUTH_GRANT_LIMIT"


# --- code redemption (3.6) ----------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"code_verifier": "w" * 50},
        {"code_verifier": None},
        {"redirect_uri": "http://127.0.0.1:1/callback"},
        {"client_id": "adm_other"},
        {"resource": "https://other.example.com/mcp"},
    ],
)
def test_redemption_refusals(oauth_on, overrides):
    code = _code(_actor())
    expected = "invalid_target" if "resource" in overrides else "invalid_grant"
    assert _token_error(_exchange, code, **overrides) == expected


def test_code_reuse_revokes_the_grant(oauth_on):
    code = _code(_actor())
    body = _exchange(code)
    assert _token_error(_exchange, code) == "invalid_grant"
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "code_reuse"


def test_code_expires(oauth_on, monkeypatch):
    code = _code(_actor())
    later = pending.store._clock() + pending.CODE_TTL + 1
    monkeypatch.setattr(pending.store, "_clock", lambda: later)
    assert _token_error(_exchange, code) == "invalid_grant"


def test_unsupported_grant_type(oauth_on):
    form = [("grant_type", "password"), ("client_id", CLIENT)]
    assert _token_error(access.exchange_token, form, IP) == "unsupported_grant_type"


# --- refresh rotation (6.3) -----------------------------------------------------------


def test_refresh_rotates(oauth_on):
    first = _connected(_actor())
    second = _refresh(first["refresh_token"])
    assert second["refresh_token"] != first["refresh_token"]
    assert _use(second["access_token"]).kind == "oauth"


def test_concurrent_refresh_loser_does_not_revoke_until_the_successor_is_used(oauth_on):
    first = _connected(_actor())
    second = _refresh(first["refresh_token"])
    # Within 30 s with an unused successor: refused, nothing issued, grant kept.
    assert _token_error(_refresh, first["refresh_token"]) == "invalid_grant"
    assert _grant_row()[0] is None
    _use(second["access_token"])  # marks the successor used
    assert _token_error(_refresh, first["refresh_token"]) == "invalid_grant"
    assert _grant_row()[0] == "refresh_reuse"
    assert _refused(second["access_token"]) == "oauth_invalid_token"


def test_previous_refresh_token_after_the_window_is_reuse(oauth_on, monkeypatch):
    first = _connected(_actor())
    _refresh(first["refresh_token"])
    later = datetime.now(UTC) + timedelta(seconds=31)
    monkeypatch.setattr(flow, "_now", lambda: later)
    assert _token_error(_refresh, first["refresh_token"]) == "invalid_grant"
    assert _grant_row()[0] == "refresh_reuse"


def test_refresh_may_narrow_but_never_widen(oauth_on):
    first = _connected(_actor())
    narrowed = _refresh(first["refresh_token"], scope="mcp:read")
    assert narrowed["scope"] == "mcp:read" and _use(narrowed["access_token"]).token.is_read_only is True
    # A wider request keeps the intersection (clients resend their original scope); never widens.
    again = _refresh(narrowed["refresh_token"], scope="mcp:read mcp:write")
    assert again["scope"] == "mcp:read"
    assert _token_error(_refresh, again["refresh_token"], scope="mcp:write") == "invalid_scope"


def test_refresh_by_another_client_is_refused(oauth_on):
    first = _connected(_actor())
    assert _token_error(_refresh, first["refresh_token"], client_id="adm_other") == "invalid_grant"


def test_token_kinds_do_not_cross(oauth_on):
    first = _connected(_actor())
    assert _token_error(_refresh, first["access_token"]) == "invalid_grant"
    with pytest.raises(access.AuthenticationError):
        access.authenticate_mcp_bearer("Bearer " + first["refresh_token"], config.load_config)


# --- revocation (RFC 7009) and connected apps ---------------------------------------------


@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
def test_revoking_either_token_revokes_the_grant(oauth_on, kind):
    body = _connected(_actor())
    access.revoke_oauth_token([("token", body[kind]), ("client_id", CLIENT)], IP)
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "client_revoked"


def test_unknown_token_revocation_is_silent(oauth_on):
    access.revoke_oauth_token([("token", "nonsense")], IP)


def test_connected_apps_list_and_disconnect(oauth_on):
    actor = _actor()
    other = _actor("bob")
    body = _connected(actor)
    apps = access.list_connected_apps(actor)
    assert [(a["client_name"], a["access"], a["redirect_host"]) for a in apps] == [("CLI", "read_write", "loopback")]
    assert access.list_connected_apps(other) == []
    assert _token_error(access.disconnect_app, other, apps[0]["id"]) == "GRANT_NOT_FOUND"
    access.disconnect_app(actor, apps[0]["id"])
    assert _refused(body["access_token"]) == "oauth_invalid_token"


def _listed(actor):
    (app,) = access.list_connected_apps(actor)
    return app["status"], app["ended_reason"]


def test_connected_apps_list_usable_first_then_newest_connected(oauth_on):
    actor = _actor()
    for _ in range(4):
        _connected(actor)
    now = datetime.now(UTC)
    with session_scope() as session:
        rows = session.scalars(select(OAuthGrant).order_by(OAuthGrant.id)).all()
        old, ended, fresh, ended_newest = rows
        old.client_name, old.created_at = "old", now - timedelta(days=2)
        old.last_used_at = now  # use does not move a row
        ended.client_name, ended.created_at = "ended", now - timedelta(days=3)
        fresh.client_name, fresh.created_at = "fresh, never used", now - timedelta(minutes=1)
        fresh.last_used_at = None
        ended_newest.client_name, ended_newest.created_at = "ended, newest", now
        for row in (ended, ended_newest):
            row.revoked_at, row.revoked_reason = now, "disconnected"
    expected = ["fresh, never used", "old", "ended, newest", "ended"]
    assert [app["client_name"] for app in access.list_connected_apps(actor)] == expected
    _configure(oauth_on, enabled=False)  # paused rows can still be disconnected: they stay first
    assert [app["client_name"] for app in access.list_connected_apps(actor)] == expected


def test_connected_apps_show_the_effective_state_without_revoking(oauth_on):
    actor = _actor()
    _connected(actor)
    assert _listed(actor) == ("active", None)
    _change_user(actor["id"], session_epoch=99)
    assert _listed(actor) == ("ended", "session_epoch")
    assert _grant_row()[0] is None  # listing never revokes; the next use does


def test_connected_apps_show_a_lowered_grant_days_expiry(monkeypatch):
    _configure(monkeypatch, grant_days=7)
    actor = _actor()
    _connected(actor)
    (before,) = access.list_connected_apps(actor)
    _configure(monkeypatch, grant_days=1)
    (after,) = access.list_connected_apps(actor)
    assert after["expires_at"] == before["created_at"] + timedelta(days=1) < before["expires_at"]
    monkeypatch.setattr(flow, "_now", lambda: datetime.now(UTC) + timedelta(days=2))
    assert _listed(actor) == ("expired", None)


def test_connected_apps_show_a_policy_change_and_a_stored_revocation(monkeypatch):
    _configure(monkeypatch)
    actor = _actor()
    _connected(actor)
    _configure(monkeypatch, clients=[])
    assert _listed(actor) == ("ended", "client_policy")
    _configure(monkeypatch)
    access.disconnect_app(actor, access.list_connected_apps(actor)[0]["id"])
    assert _listed(actor) == ("ended", "disconnected")


def test_connected_apps_show_paused_when_oauth_is_off_and_can_still_disconnect(monkeypatch):
    _configure(monkeypatch)
    actor = _actor()
    body = _connected(actor)
    _configure(monkeypatch, enabled=False)
    (app,) = access.list_connected_apps(actor)
    assert (app["status"], app["ended_reason"]) == ("paused", "oauth_disabled")
    assert app["expires_at"] > datetime.now(UTC)
    access.disconnect_app(actor, app["id"])
    _configure(monkeypatch)
    assert _listed(actor) == ("ended", "disconnected")
    assert _refused(body["access_token"]) == "oauth_invalid_token"


def test_connected_apps_off_show_the_real_state_of_dead_connections(monkeypatch):
    _configure(monkeypatch, grant_days=7)
    actor = _actor()
    _connected(actor)
    _configure(monkeypatch, enabled=False, grant_days=7)
    monkeypatch.setattr(flow, "_now", lambda: datetime.now(UTC) + timedelta(days=8))
    assert _listed(actor) == ("expired", None)
    monkeypatch.setattr(flow, "_now", lambda: datetime.now(UTC))
    _change_user(actor["id"], session_epoch=99)
    assert _listed(actor) == ("ended", "session_epoch")
    assert _grant_row()[0] is None


def test_connected_apps_paused_by_mcp_off_say_so(monkeypatch):
    from another_s3_manager.constants import CONFIG_FILE

    _configure(monkeypatch)
    actor = _actor()
    _connected(actor)
    stored = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    CONFIG_FILE.write_text(json.dumps({**stored, "mcp_enabled": False}), encoding="utf-8")
    config.load_config(force_reload=True)
    assert _listed(actor) == ("paused", "mcp_disabled")


def test_connected_apps_check_a_legacy_account_without_a_generation(oauth_on):
    actor = _actor()
    _connected(actor)
    _change_user(actor["id"], auth_generation=None)
    # The next use would materialize a new generation that cannot match the grant.
    assert _listed(actor) == ("ended", "account")
    assert _grant_row()[0] is None  # listing never revokes or materializes
    with session_scope() as session:
        assert session.get(User, actor["id"]).auth_generation is None


def test_connected_apps_show_a_password_grant_ended_by_local_login(oauth_on):
    actor = _actor()
    _connected(actor)
    oauth_on.setenv("LOCAL_LOGIN", "admins")
    assert _listed(actor) == ("ended", "local_login")


# --- the single validity check (6.4) --------------------------------------------------------


def _change_user(user_id, **values):
    with session_scope() as session:
        row = session.get(User, user_id)
        for key, value in values.items():
            setattr(row, key, value)


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"is_disabled": True}, "account"),
        ({"session_epoch": 99}, "session_epoch"),
        ({"must_change_password": True}, "password_change_required"),
    ],
)
def test_account_changes_revoke_the_grant(oauth_on, change, reason):
    actor = _actor()
    body = _connected(actor)
    _change_user(actor["id"], **change)
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == reason
    assert _token_error(_refresh, body["refresh_token"]) == "invalid_grant"


def test_tightened_client_policy_revokes(monkeypatch):
    _configure(monkeypatch)
    body = _connected(_actor())
    _configure(monkeypatch, clients=[])
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "client_policy"


def test_admin_policy_revokes_existing_admin_grants(monkeypatch):
    _configure(monkeypatch)
    body = _connected(_actor("root", admin=True))
    _configure(monkeypatch, allow_admin_accounts=False)
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "admin_policy"


def test_turning_oauth_off_keeps_grants(monkeypatch):
    _configure(monkeypatch)
    body = _connected(_actor())
    _configure(monkeypatch, enabled=False)
    assert _refused(body["access_token"]) == "oauth_disabled"
    assert _token_error(_refresh, body["refresh_token"]) == "invalid_grant"
    _configure(monkeypatch)
    assert _use(body["access_token"]).kind == "oauth"
    assert _grant_row()[0] is None


def test_a_changed_public_url_refuses_without_revoking(monkeypatch):
    _configure(monkeypatch)
    body = _connected(_actor())
    monkeypatch.setenv("PUBLIC_URL", "https://new.example.com")
    config.load_config(force_reload=True)
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] is None


def test_lowered_grant_days_take_effect_at_once(monkeypatch):
    _configure(monkeypatch, grant_days=7)
    body = _connected(_actor())
    _configure(monkeypatch, grant_days=1)
    later = datetime.now(UTC) + timedelta(days=2)
    monkeypatch.setattr(flow, "_now", lambda: later)
    assert _token_error(_refresh, body["refresh_token"]) == "invalid_grant"
    assert _grant_row()[0] == "expired"


def test_expired_access_token_is_refused(oauth_on, monkeypatch):
    body = _connected(_actor())
    later = datetime.now(UTC) + timedelta(minutes=61)
    monkeypatch.setattr(flow, "_now", lambda: later)
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] is None


# --- condition 7 and the client re-check (spec 12, S4.3) ------------------------------------


@pytest.mark.parametrize(
    "policy,admin,revoked",
    # "off" needs a configured OIDC provider (config refuses it otherwise), so it is not here.
    [("all", False, False), ("all", True, False), ("admins", False, True), ("admins", True, False)],
)
def test_local_login_policy_revokes_password_grants(oauth_on, policy, admin, revoked):
    body = _connected(_actor("root" if admin else "alice", admin=admin))
    oauth_on.setenv("LOCAL_LOGIN", policy)
    if revoked:
        assert _refused(body["access_token"]) == "oauth_invalid_token"
        assert _grant_row()[0] == "local_login"
    else:
        assert _use(body["access_token"]).kind == "oauth"


def _connect_cimd(monkeypatch):
    from another_s3_manager.access.oauth import cimd

    document = {
        "client_id": "https://claude.ai/client",
        "client_name": "Claude",
        "redirect_uris": ["https://claude.ai/api/callback"],
    }
    monkeypatch.setattr(cimd, "_download", lambda url: document)
    start = _authorize(client_id="https://claude.ai/client", redirect_uri="https://claude.ai/api/callback")
    redirect = access.decide_authorization(_actor(), start.request_id, start.binding, approve=True, allow_write=True)
    code = parse_qs(urlsplit(redirect).query)["code"][0]
    return _exchange(code, client_id="https://claude.ai/client", redirect_uri="https://claude.ai/api/callback")


def test_switching_to_configured_mode_revokes_cimd_grants(monkeypatch):
    _configure(monkeypatch)
    body = _connect_cimd(monkeypatch)
    _configure(monkeypatch, clients_allowed="configured")
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "client_policy"


def test_untrusting_a_host_revokes_its_known_grants(monkeypatch):
    _configure(monkeypatch)
    body = _connect_cimd(monkeypatch)
    _configure(monkeypatch, trusted_client_hosts=["vscode.dev"])
    assert _refused(body["access_token"]) == "oauth_invalid_token"
    assert _grant_row()[0] == "client_policy"


# --- races (6.3, P1-1) -------------------------------------------------------------------


def test_two_refreshes_at_once_one_wins_and_nothing_is_revoked(oauth_on):
    import threading

    first = _connected(_actor())
    barrier = threading.Barrier(2)
    outcomes = []

    def refresh():
        barrier.wait()
        try:
            outcomes.append(_refresh(first["refresh_token"])["scope"])
        except access.OAuthError as error:
            outcomes.append(error.code)

    threads = [threading.Thread(target=refresh) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["invalid_grant", "mcp:read mcp:write"]
    assert _grant_row()[0] is None


def test_a_rotation_during_use_keeps_its_successor_unused(oauth_on, monkeypatch):
    """The use path reads without a lock; a rotation that commits between its read and its
    UPDATE must not get its fresh successor marked used by the older generation's token."""
    first = _connected(_actor())
    second = _refresh(first["refresh_token"])
    original = grants.check
    rotated = {}

    def check_with_a_rotation_in_between(*args, **kwargs):
        if not rotated:
            rotated["started"] = True  # the rotation runs this check too
            rotated["third"] = _refresh(second["refresh_token"])
        return original(*args, **kwargs)

    monkeypatch.setattr(grants, "check", check_with_a_rotation_in_between)
    _use(second["access_token"])
    monkeypatch.setattr(grants, "check", original)
    with session_scope() as session:
        assert session.execute(select(OAuthGrant.refresh_successor_used)).scalar_one() is False
    # The previous token (second) inside the window with an unused successor: refused, not revoked.
    assert _token_error(_refresh, second["refresh_token"]) == "invalid_grant"
    assert _grant_row()[0] is None
    assert _use(rotated["third"]["access_token"]).kind == "oauth"


def test_use_takes_no_writer_lock(oauth_on, monkeypatch):
    from another_s3_manager.access import users as access_users

    body = _connected(_actor())
    _use(body["access_token"])  # first use records last_used_at

    def no_writer():
        raise AssertionError("the use path took the writer lock")

    monkeypatch.setattr(access_users, "write_scope", no_writer)
    assert _use(body["access_token"]).kind == "oauth"


# --- inline purge (6.5) --------------------------------------------------------------------


def test_inline_purge_removes_only_old_rows_in_batches(oauth_on, monkeypatch):
    actor = _actor()
    now = datetime.now(UTC)
    old, recent = now - timedelta(days=31), now - timedelta(days=29)

    def add(name, **times):
        with session_scope() as session:
            session.add(
                OAuthGrant(
                    user_id=actor["id"],
                    auth_generation=actor["auth_generation"],
                    session_epoch=actor["session_epoch"],
                    amr="pwd",
                    client_id=CLIENT,
                    client_kind="configured",
                    client_name=name,
                    redirect_host="loopback",
                    scope="mcp:read",
                    resource=PUBLIC + "/mcp",
                    refresh_hash=hashlib.sha256(name.encode()).hexdigest(),
                    created_at=times.get("created_at", old - timedelta(days=7)),
                    expires_at=times["expires_at"],
                    revoked_at=times.get("revoked_at"),
                    revoked_reason="test" if times.get("revoked_at") else None,
                )
            )

    add("revoked-old-1", expires_at=now + timedelta(days=1), revoked_at=old, created_at=now)
    add("revoked-old-2", expires_at=now + timedelta(days=1), revoked_at=old, created_at=now)
    add("revoked-recent", expires_at=now + timedelta(days=1), revoked_at=recent, created_at=now)
    add("expired-recent", expires_at=recent)
    monkeypatch.setattr(grants, "PURGE_BATCH", 1)

    def names():
        with session_scope() as session:
            return sorted(session.scalars(select(OAuthGrant.client_name)).all())

    _connected(actor)
    assert len([n for n in names() if n.startswith("revoked-old")]) == 1
    _connected(actor)
    assert names() == ["CLI", "CLI", "expired-recent", "revoked-recent"]


# --- anonymous endpoint limits (S6) -----------------------------------------------------------


def test_revocation_is_rate_limited_per_ip(oauth_on, monkeypatch):
    from another_s3_manager.access.oauth import limits

    monkeypatch.setattr(limits, "revoke_limiter", limits.RateLimiter(2))
    access.revoke_oauth_token([("token", "x")], IP)
    access.revoke_oauth_token([("token", "x")], IP)
    assert _token_error(access.revoke_oauth_token, [("token", "x")], IP) == "rate_limited"
    access.revoke_oauth_token([("token", "x")], "198.51.100.1")


def test_token_limit_also_binds_per_ip_across_client_ids(oauth_on, monkeypatch):
    from another_s3_manager.access.oauth import limits

    monkeypatch.setattr(limits, "token_ip_limiter", limits.RateLimiter(2))
    for index in range(2):
        form = [("grant_type", "refresh_token"), ("client_id", f"adm_x{index}"), ("refresh_token", "x")]
        assert _token_error(access.exchange_token, form, IP) == "invalid_grant"
    form = [("grant_type", "refresh_token"), ("client_id", "adm_x9"), ("refresh_token", "x")]
    assert _token_error(access.exchange_token, form, IP) == "rate_limited"


def test_unknown_refresh_token_takes_no_writer_lock(oauth_on, monkeypatch):
    from another_s3_manager.access import users as access_users
    from another_s3_manager.access.oauth import tokens

    monkeypatch.setattr(access_users, "write_scope", lambda: pytest.fail("writer lock for an unknown token"))
    assert _token_error(_refresh, tokens.new_refresh()[0]) == "invalid_grant"
    access.revoke_oauth_token([("token", tokens.new_refresh()[0])], IP)


def test_a_full_store_sends_busy_back_to_the_client(oauth_on, monkeypatch):
    monkeypatch.setattr(pending, "MAX_PENDING", 0)
    with pytest.raises(access.OAuthError) as error:
        _authorize()
    assert error.value.code == "BUSY" and error.value.redirectable
    query = parse_qs(urlsplit(error.value.redirect).query)
    assert error.value.redirect.startswith("http://127.0.0.1:33418/callback?")
    assert query["error"] == ["temporarily_unavailable"] and query["state"] == ["st"]


def test_busy_at_the_decision_keeps_the_request_for_a_retry(oauth_on, monkeypatch):
    actor = _actor()
    start = _authorize()
    monkeypatch.setattr(pending, "MAX_CODES", 0)
    decide = access.decide_authorization
    assert _token_error(decide, actor, start.request_id, start.binding, approve=True, allow_write=False) == "BUSY"
    monkeypatch.setattr(pending, "MAX_CODES", 500)
    redirect = decide(actor, start.request_id, start.binding, approve=True, allow_write=False)
    assert "code" in parse_qs(urlsplit(redirect).query)


def test_a_pat_that_happens_to_start_like_an_access_token_stays_a_pat(oauth_on):
    with pytest.raises(access.AuthenticationError) as error:
        access.authenticate_mcp_bearer("Bearer as3m_oat_" + "x" * 34, config.load_config)
    assert error.value.code != "oauth_invalid_token"


def test_sso_window_closing_at_the_grant_end_reads_expired():
    from another_s3_manager.access.oauth.settings import OAuthSettings

    settings = OAuthSettings(True, PUBLIC, "known", frozenset(), {}, 7, 60, 15, True)
    now = datetime.now(UTC)
    grant = grants.GrantFacts(1, "g", 0, "oidc", CLIENT, "configured", PUBLIC + "/mcp", now, now + timedelta(days=7))
    near_end = {"sso_authz_valid_until": now + timedelta(days=7) - timedelta(minutes=10)}
    early = {"sso_authz_valid_until": now + timedelta(days=2)}
    assert grants._sso_freshness_reason(grant, near_end, settings) == "expired"
    assert grants._sso_freshness_reason(grant, early, settings) == "sso_freshness"
