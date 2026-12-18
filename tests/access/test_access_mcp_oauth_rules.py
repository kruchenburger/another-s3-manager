"""MCP OAuth rules without a flow (1.8.0): settings, client ids, redirects, tokens, store, limits."""

import pytest

from another_s3_manager.access.oauth import cimd, clients, limits, pending, redirects, settings, tokens

PUBLIC = "https://asm.example.com"


def _settings(monkeypatch, section=None, public=PUBLIC):
    monkeypatch.setenv("PUBLIC_URL", public)
    return settings.mcp_oauth_settings({"mcp_oauth": {"enabled": True, **(section or {})}})


# --- settings ---------------------------------------------------------------


def test_off_by_default_and_needs_no_public_url():
    current = settings.mcp_oauth_settings({})
    assert current.enabled is False and current.public_url == ""


def test_environment_wins_over_the_file(monkeypatch):
    monkeypatch.setenv("PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("MCP_OAUTH_ENABLED", "true")
    assert settings.mcp_oauth_settings({"mcp_oauth": {"enabled": False}}).enabled is True
    monkeypatch.setenv("MCP_OAUTH_ENABLED", "false")
    assert settings.mcp_oauth_settings({"mcp_oauth": {"enabled": True}}).enabled is False


@pytest.mark.parametrize(
    "section,public,message",
    [
        ({}, "", "requires PUBLIC_URL"),
        ({}, "http://asm.example.com", "https PUBLIC_URL"),
        ({"surprise": 1}, PUBLIC, "Unsupported mcp_oauth setting"),
        ({"clients_allowed": "everyone"}, PUBLIC, "clients_allowed"),
        ({"grant_days": 31}, PUBLIC, "grant_days"),
        ({"access_token_minutes": 4}, PUBLIC, "access_token_minutes"),
        ({"recent_sign_in_minutes": True}, PUBLIC, "recent_sign_in_minutes"),
        ({"trusted_client_hosts": ["Claude.AI"]}, PUBLIC, "trusted_client_hosts"),
        ({"clients": [{"id": "cli", "name": "x", "redirect_uris": ["https://a.example/cb"]}]}, PUBLIC, "adm_"),
        ({"clients": [{"id": "adm_x", "name": "x", "redirect_uris": ["javascript://x.y/cb"]}]}, PUBLIC, "refused"),
        ({"clients": [{"id": "adm_x", "name": "x", "redirect_uris": ["http://a.example/cb"]}]}, PUBLIC, "http"),
        ({"clients": [{"id": "adm_x", "name": "x", "redirect_uris": ["myapp://cb"]}]}, PUBLIC, "reverse-domain"),
    ],
)
def test_bad_settings_are_refused(monkeypatch, section, public, message):
    with pytest.raises(ValueError, match=message):
        _settings(monkeypatch, section, public)


def test_loopback_public_url_may_use_http(monkeypatch):
    assert _settings(monkeypatch, public="http://127.0.0.1:8080").resource == "http://127.0.0.1:8080/mcp"


def test_public_url_must_carry_the_base_path(monkeypatch):
    from another_s3_manager import config

    monkeypatch.setenv("BASE_PATH", "/teamx")
    config.reset_base_path_cache()
    with pytest.raises(ValueError, match="base path"):
        _settings(monkeypatch)
    assert _settings(monkeypatch, public=PUBLIC + "/teamx").public_path == "/teamx"


def test_available_needs_mcp_enabled(monkeypatch):
    current = _settings(monkeypatch)
    assert settings.available(current, {}) is True
    assert settings.available(current, {"mcp_enabled": False}) is False


# --- client ids (CIMD URL syntax, S7) ----------------------------------------


@pytest.mark.parametrize(
    "client_id",
    [
        "https://claude.ai/oauth/mcp-client",
        "https://app.example.com/client.json",
    ],
)
def test_valid_cimd_client_ids(client_id):
    assert cimd.client_id_host(client_id) is not None and clients.syntax_ok(client_id)


@pytest.mark.parametrize(
    "client_id",
    [
        "http://claude.ai/client",
        "https://claude.ai",
        "https://claude.ai/",
        "https://claude.ai:8443/client",
        "https://127.0.0.1/client",
        "https://Claude.ai/client",
        "https://claude.ai/a/../client",
        "https://claude.ai/client?x=1",
        "https://claude.ai/client#x",
        "https://user@claude.ai/client",
        "https://claude.ai/a%2fb",
        "https://claude.ai/a\\b",
        "x" * 300,
        "adm_",
        "adm_UPPER",
        None,
    ],
)
def test_invalid_client_ids_never_reach_a_lookup(client_id):
    assert not clients.syntax_ok(client_id)


def test_client_policy_kinds(monkeypatch):
    known = _settings(monkeypatch)
    assert clients.policy_kind("https://claude.ai/c", known) == "known"
    assert clients.policy_kind("https://tool.example.org/c", known) is None
    anyone = _settings(monkeypatch, {"clients_allowed": "any"})
    assert clients.policy_kind("https://tool.example.org/c", anyone) == "unknown"
    configured = _settings(monkeypatch, {"clients_allowed": "configured"})
    assert clients.policy_kind("https://claude.ai/c", configured) is None
    # unknown -> known keeps a grant; any other change is a tightening.
    assert clients.still_allowed("https://tool.example.org/c", "unknown", known) is False
    assert clients.still_allowed("https://claude.ai/c", "unknown", known) is True
    assert clients.still_allowed("https://claude.ai/c", "known", configured) is False


def test_client_names_are_cleaned():
    assert clients.clean_name("Evil\u202eApp\x00 \n  Name", "fallback") == "EvilApp Name"
    assert clients.clean_name("", "host.example") == "host.example"
    assert len(clients.clean_name("x" * 500, "f")) == 100


# --- redirects (S2, S10) -------------------------------------------------------


@pytest.mark.parametrize(
    "requested,registered,expected",
    [
        ("http://127.0.0.1:5555/cb", "http://127.0.0.1/cb", True),
        ("http://localhost:1/cb", "http://localhost:2/cb", True),
        ("http://127.0.0.1:5555/cb", "http://localhost/cb", False),
        ("http://127.0.0.1:5555/cb/", "http://127.0.0.1/cb", False),
        ("https://app.example.com/cb", "https://app.example.com/cb", True),
        ("https://APP.example.com:443/cb", "https://app.example.com/cb", True),
        ("https://app.example.com:8443/cb", "https://app.example.com/cb", False),
        ("https://app.example.com/cb?x=1", "https://app.example.com/cb", False),
        ("https://app.example.com/CB", "https://app.example.com/cb", False),
        ("https://app.example.com/cb#f", "https://app.example.com/cb", False),
        ("https://u@app.example.com/cb", "https://app.example.com/cb", False),
    ],
)
def test_exact_redirect_matching(requested, registered, expected):
    assert redirects.matches(requested, registered) is expected


def test_cimd_redirects_unknown_clients_only_loopback():
    assert redirects.allowed_for_cimd("http://127.0.0.1/cb", "tool.example.org", trusted=False)
    assert not redirects.allowed_for_cimd("https://tool.example.org/cb", "tool.example.org", trusted=False)
    assert redirects.allowed_for_cimd("https://claude.ai/cb", "claude.ai", trusted=True)
    assert not redirects.allowed_for_cimd("https://evil.example/cb", "claude.ai", trusted=True)


def test_unknown_client_redirect_must_be_loopback():
    client = clients.Client("https://t.example.org/c", "unknown", "T", ("https://t.example.org/cb",), "t.example.org")
    assert not clients.redirect_allowed(client, "https://t.example.org/cb")


def test_redirect_parameters_are_appended_to_the_stored_uri():
    assert redirects.with_query("http://127.0.0.1:5/cb?a=1", {"code": "c", "state": None}) == (
        "http://127.0.0.1:5/cb?a=1&code=c"
    )
    assert redirects.display_host("http://127.0.0.1:5/cb") == "loopback"


def test_display_host_claims_only_what_is_known():
    assert redirects.display_host("https://Claude.ai:443/api/cb") == "claude.ai"
    assert redirects.display_host("http://[::1]:5/cb") == "loopback"
    # A private scheme opens whichever app registered it: only the scheme is shown.
    assert redirects.display_host("cursor://anysphere.cursor-mcp/cb") == "cursor://"
    assert redirects.display_host("not a uri") == ""


# --- token formats (6.2) ----------------------------------------------------------


def test_access_token_is_bound_to_the_resource():
    token = tokens.mint_access(7, 123, 456, PUBLIC + "/mcp")
    assert token.startswith("as3m_oat_")
    assert tokens.parse_access(token, PUBLIC + "/mcp") == (7, 123, 456)
    assert tokens.parse_access(token, "https://other.example.com/mcp") is None
    tampered = token[:-2] + ("A" if token[-2] != "A" else "B") + token[-1]
    assert tokens.parse_access(tampered, PUBLIC + "/mcp") is None


def test_token_kinds_never_cross():
    refresh, digest = tokens.new_refresh()
    assert tokens.looks_like_refresh(refresh) and digest == tokens.refresh_hash(refresh)
    assert tokens.parse_access(refresh, PUBLIC + "/mcp") is None
    assert not tokens.looks_like_refresh(tokens.mint_access(1, 1, 1, PUBLIC + "/mcp"))


# --- pending store (6.1, S5, S6) ---------------------------------------------------


def _request(binding="b"):
    return pending.PendingRequest(
        pending.digest(binding), "adm_x", "configured", "X", "http://127.0.0.1/cb", None, "c" * 43, 0.0
    )


def test_store_binds_requests_to_the_browser_and_decides_once():
    store = pending.Store()
    request_id = store.add_request(_request())
    with pytest.raises(pending.RequestRefused, match="OAUTH_OTHER_BROWSER"):
        store.peek(request_id, "other")
    request = store.peek(request_id, "b")
    store.decide(request_id, "b", request, None)
    with pytest.raises(pending.RequestRefused, match="OAUTH_REQUEST_DECIDED"):
        store.decide(request_id, "b", request, None)
    with pytest.raises(pending.RequestRefused, match="OAUTH_REQUEST_EXPIRED"):
        store.peek("unknown", "b")


def test_store_decide_leaves_the_request_undecided_when_codes_are_full(monkeypatch):
    store = pending.Store()
    request_id = store.add_request(_request())
    request = store.peek(request_id, "b")
    code = pending.PendingCode(request, 1, "g", 0, "pwd", "mcp:read", 0.0)
    monkeypatch.setattr(pending, "MAX_CODES", 0)
    with pytest.raises(pending.StoreFull):
        store.decide(request_id, "b", request, code)
    assert store.peek(request_id, "b") == request  # still live: a retry can approve
    monkeypatch.setattr(pending, "MAX_CODES", 500)
    raw = store.decide(request_id, "b", request, code)
    assert store.redeem(raw) == (code, True)
    with pytest.raises(pending.RequestRefused, match="OAUTH_REQUEST_DECIDED"):
        store.decide(request_id, "b", request, None)


def test_store_decide_denies_without_a_code():
    store = pending.Store()
    request_id = store.add_request(_request())
    request = store.peek(request_id, "b")
    assert store.decide(request_id, "b", request, None) is None
    with pytest.raises(pending.RequestRefused, match="OAUTH_REQUEST_DECIDED"):
        store.peek(request_id, "b")


def _approved_code(store):
    """Issue a code the way flow does: one approved decision on a fresh request."""
    request_id = store.add_request(_request())
    request = store.peek(request_id, "b")
    return store.decide(request_id, "b", request, pending.PendingCode(request, 1, "g", 0, "pwd", "mcp:read", 0.0))


def test_store_expires_requests_and_codes():
    now = [1000.0]
    store = pending.Store(clock=lambda: now[0])
    request_id = store.add_request(_request())
    code = _approved_code(store)
    now[0] += pending.CODE_TTL + 1
    assert store.redeem(code) == (None, False)
    now[0] += pending.REQUEST_TTL
    with pytest.raises(pending.RequestRefused, match="OAUTH_REQUEST_EXPIRED"):
        store.peek(request_id, "b")


def test_store_detects_a_second_redemption():
    store = pending.Store()
    raw = _approved_code(store)
    code, first = store.redeem(raw)
    assert first is True
    again, second = store.redeem(raw)
    assert again is code and second is False
    assert store.attach_grant(code, 5) is True


def test_store_refuses_new_entries_when_full(monkeypatch):
    monkeypatch.setattr(pending, "MAX_PENDING", 2)
    store = pending.Store()
    first = store.add_request(_request())
    store.add_request(_request())
    with pytest.raises(pending.StoreFull):
        store.add_request(_request())
    # Nothing was evicted.
    assert store.peek(first, "b") is not None


# --- limits (S6) ---------------------------------------------------------------------


def test_rate_limiter_counts_failures_twice():
    now = [0.0]
    limiter = limits.RateLimiter(3, clock=lambda: now[0])
    assert limiter.allow("k")
    limiter.penalize("k")
    assert limiter.allow("k")
    assert not limiter.allow("k")
    assert limiter.allow("other")
    now[0] += 61
    assert limiter.allow("k")


def test_config_file_with_bad_oauth_settings_is_invalid():
    from another_s3_manager import config
    from another_s3_manager.constants import CONFIG_FILE

    CONFIG_FILE.write_text('{"roles": [], "mcp_oauth": {"enabled": true}}', encoding="utf-8")
    with pytest.raises(config.ConfigInvalid, match="requires PUBLIC_URL"):
        config.load_config(force_reload=True)
