"""Serving ASM under a sub-path (ASM-86): web_base.BasePathMiddleware and its main.py wiring.

ASM accepts both forms of every request: with the base stripped by the proxy (s3manager's
ROOT_URL contract, nginx `proxy_pass .../;`) and with it kept (`proxy_pass http://app;`,
ingress without rewrite). The app always sees the internal path, so every path-based guard
holds in both forms; these tests pin that, plus the browser-visible URLs ASM emits.
"""

import hashlib
import logging

import pytest

from another_s3_manager import access, auth, config, web_base

BASE = "/teamx"
SUFFIX = "-" + hashlib.sha256(BASE.encode()).hexdigest()[:12]
INDEX = "<!doctype html><html><head><title>ASM</title></head><body><div id='root'></div></body></html>"


@pytest.fixture
def based(monkeypatch):
    set_base(monkeypatch, BASE)


def set_base(monkeypatch, value):
    """Change the base path mid-process; startup does the same reset (config.base_path is cached)."""
    if value is None:
        monkeypatch.delenv("BASE_PATH", raising=False)
    else:
        monkeypatch.setenv("BASE_PATH", value)
    config.reset_base_path_cache()


@pytest.fixture
def spa_dir(tmp_path, monkeypatch):
    from another_s3_manager import main

    (tmp_path / "index.html").write_text(INDEX, encoding="utf-8")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log('asm')", encoding="utf-8")
    monkeypatch.setattr(main, "_SPA_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def main_log(caplog, monkeypatch):
    logger = logging.getLogger("another_s3_manager.main")
    monkeypatch.setattr(logger, "disabled", False)
    monkeypatch.setattr(logger, "propagate", False)
    logger.addHandler(caplog.handler)
    yield caplog
    logger.removeHandler(caplog.handler)


def _mcp_disabled(monkeypatch):
    import another_s3_manager.config as config_module

    original = config_module.load_config()
    monkeypatch.setattr(config_module, "load_config", lambda force_reload=False: {**original, "mcp_enabled": False})


# --- Routing in both forms -------------------------------------------------------------


@pytest.mark.parametrize("path", ["/api/app-info", "/health", "/metrics"])
def test_stripped_and_unstripped_reach_same_route(app_client, based, path):
    stripped = app_client.get(path)
    unstripped = app_client.get(BASE + path)
    assert stripped.status_code == unstripped.status_code == 200
    assert stripped.headers["content-type"] == unstripped.headers["content-type"]
    if path == "/api/app-info":
        assert stripped.json() == unstripped.json()


def test_a_lookalike_prefix_is_not_stripped(app_client, based, spa_dir):
    # /teamxy is not under /teamx: it reaches the SPA catch-all as an unknown page.
    for path in ("/teamxy/health", "/teamxy/api/app-info"):
        assert "<div id='root'>" in app_client.get(path).text


@pytest.mark.parametrize("path", [BASE, BASE + "/"])
def test_base_alone_serves_index(app_client, based, spa_dir, path):
    response = app_client.get(path)
    assert response.status_code == 200
    assert "<div id='root'>" in response.text


def test_index_injects_base_and_meta(app_client, based, spa_dir):
    for path in (BASE + "/r/x/b/y/p/a/b", "/r/x/b/y/p/a/b", BASE + "/login"):
        response = app_client.get(path)
        assert response.status_code == 200
        assert response.text.startswith(
            '<!doctype html><html><head><base href="/teamx/"><meta name="asm-base-path" content="/teamx"><title>'
        )
    assert app_client.get(BASE + "/login").headers["cache-control"] == "no-store"


def test_index_without_base_injects_root_base(app_client, spa_dir):
    response = app_client.get("/r/x/b/y/p/a/b")
    assert response.text.startswith(
        '<!doctype html><html><head><base href="/"><meta name="asm-base-path" content=""><title>'
    )


def test_inject_base_escapes_and_handles_a_missing_head():
    assert web_base.inject_base("<html></html>", "/a") == (
        '<base href="/a/"><meta name="asm-base-path" content="/a"><html></html>'
    )
    assert '"/a&quot;b/"' in web_base.inject_base("<head></head>", '/a"b')


def test_assets_served_under_base(app_client, based, spa_dir):
    for path in (BASE + "/assets/app.js", "/assets/app.js"):
        response = app_client.get(path)
        assert response.status_code == 200
        assert response.text == "console.log('asm')"


def test_reserved_json_404_under_base(app_client, based, spa_dir):
    for path in (
        BASE + "/api/definitely-not-a-route",
        "/api/definitely-not-a-route",
        BASE + "/mcp/x",
        BASE + "/metrics",
    ):
        response = app_client.get(path)
        assert "<div id='root'>" not in response.text
    response = app_client.get(BASE + "/api/definitely-not-a-route")
    assert response.status_code == 404 and response.json() == {"detail": "Not found"}


# --- Redirects and other browser-visible URLs ------------------------------------------


async def _run(middleware, path):
    """Drive the middleware with one request; return (sent messages, the scope passed in)."""
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "path": path, "raw_path": path.encode(), "root_path": "", "headers": []}
    await middleware(scope, receive, send)
    return sent, scope


def _redirecting_app(location: bytes, seen: dict):
    async def app(scope, receive, send):
        seen.update(scope)
        await send({"type": "http.response.start", "status": 302, "headers": [(b"location", location)]})
        await send({"type": "http.response.body", "body": b""})

    return app


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        (b"/mcp/", b"/teamx/mcp/"),
        (b"/login?sso_error=idp_unavailable", b"/teamx/login?sso_error=idp_unavailable"),
        (b"//evil.example/x", b"//evil.example/x"),
        (b"https://idp.example/authorize?x=1", b"https://idp.example/authorize?x=1"),
    ],
)
async def test_location_prefixed_only_when_root_relative(location, expected):
    seen: dict = {}
    middleware = web_base.BasePathMiddleware(_redirecting_app(location, seen), lambda: BASE)
    sent, _ = await _run(middleware, BASE + "/api/auth/oidc/login")
    assert sent[0]["headers"] == [(b"location", expected)]
    assert seen["path"] == "/api/auth/oidc/login" and seen["raw_path"] == b"/api/auth/oidc/login"
    assert seen["root_path"] == ""


async def test_scope_is_copied_so_the_access_log_keeps_the_received_path():
    seen: dict = {}
    middleware = web_base.BasePathMiddleware(_redirecting_app(b"/x", seen), lambda: BASE)
    _, scope = await _run(middleware, BASE)
    assert seen["path"] == "/" and seen["raw_path"] == b"/"
    assert scope["path"] == BASE


async def test_passthrough_without_base_identical():
    received = {}

    async def app(scope, receive, send):
        received.update(scope=scope, receive=receive, send=send)

    async def receive():
        return {}

    async def send(message):
        return None

    scope = {"type": "http", "path": "/teamx/api", "raw_path": b"/teamx/api", "headers": []}
    await web_base.BasePathMiddleware(app, lambda: "")(scope, receive, send)
    # Same objects: no scope copy and no send wrapper, so responses are byte-identical.
    assert received["scope"] is scope and received["send"] is send and received["receive"] is receive
    assert scope["path"] == "/teamx/api"


def test_bare_mcp_under_base_is_served_not_redirected(app_client, based, alice_with_token):
    # main.py serves a bare /mcp directly (no 307), and so does /teamx/mcp: the request
    # reaches the MCP mount (whose session manager only runs inside the lifespan, hence 500).
    # Since 1.8.0 a request without a valid bearer is answered 401 first, so it carries a PAT.
    from fastapi.testclient import TestClient

    import another_s3_manager.main as main

    client = TestClient(main.app, raise_server_exceptions=False)
    headers = {"Authorization": f"Bearer {alice_with_token[1]}"}
    response = client.get(BASE + "/mcp", headers=headers, follow_redirects=False)
    assert response.status_code == 500 and "location" not in response.headers


def test_oidc_error_redirect_prefixed(app_client, based, monkeypatch):
    monkeypatch.setattr(access, "start_oidc_login", lambda *args: access.OidcStart("/login", (), "OIDC_UNAVAILABLE"))
    for path in (BASE + "/api/auth/oidc/login", "/api/auth/oidc/login"):
        response = app_client.get(path, headers={"Accept": "text/html"}, follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"] == "/teamx/login?sso_error=idp_unavailable"


def test_oidc_callback_meta_refresh_prefixed(app_client, based):
    from unittest.mock import AsyncMock, patch

    completion = access.OidcCompletion("/r/x/b/y", session="fixture", lifetime_minutes=5)
    with patch.object(access, "complete_oidc_login", AsyncMock(return_value=completion)):
        response = app_client.get(BASE + "/api/auth/oidc/callback", follow_redirects=False)
    assert response.status_code == 200
    assert 'content="0;url=/teamx/r/x/b/y"' in response.text and 'href="/teamx/r/x/b/y"' in response.text


# --- Cookies ---------------------------------------------------------------------------


@pytest.fixture
def secure_client(app_client, monkeypatch):
    from fastapi.testclient import TestClient

    import another_s3_manager.main as main
    from another_s3_manager import constants

    monkeypatch.setattr(constants, "COOKIE_SECURE", True)
    return TestClient(main.app, base_url="https://testserver")


def _login(client, path):
    import another_s3_manager.users as users_module
    from another_s3_manager.access import service
    from tests.test_main import ensure_admin_exists

    service._login_attempts.clear()
    ensure_admin_exists(auth, users_module)
    response = client.post(path, data={"username": "admin", "password": "admin123"})
    assert response.status_code == 200
    return response


def test_cookie_names_suffixed_path_root(secure_client, based):
    response = _login(secure_client, BASE + "/api/login")
    headers = response.headers.get_list("set-cookie")
    session = next(h for h in headers if h.startswith(f"__Host-access_token{SUFFIX}="))
    assert "Path=/;" in session and "Secure" in session and "domain" not in session.lower()
    assert not any(h.startswith("__Host-access_token=") for h in headers)
    assert secure_client.get(BASE + "/api/me").json()["username"] == "admin"
    assert secure_client.get("/api/me").json()["username"] == "admin"


def test_cookie_names_unchanged_without_base(secure_client):
    headers = _login(secure_client, "/api/login").headers.get_list("set-cookie")
    assert any(h.startswith("__Host-access_token=") for h in headers)
    assert auth.cookie_name("__Host-oidc_tx_abc") == "__Host-oidc_tx_abc"


def test_another_instances_session_is_not_ours(secure_client, based, monkeypatch):
    _login(secure_client, BASE + "/api/login")
    set_base(monkeypatch, "/teamy")
    assert secure_client.get("/teamy/api/me").status_code == 401
    set_base(monkeypatch, None)
    assert secure_client.get("/api/me").status_code == 401


def test_tx_cookies_suffixed_in_secure_mode(secure_client, based, monkeypatch):
    operations = (access.CookieOperation("oidc_tx_abcd1234", "v", 600),)
    monkeypatch.setattr(access, "start_oidc_login", lambda *args: access.OidcStart("https://idp/x", operations))
    response = secure_client.get(BASE + "/api/auth/oidc/login", follow_redirects=False)
    tx = response.headers["set-cookie"]
    assert tx.startswith(f"__Host-oidc_tx_abcd1234{SUFFIX}=") and "Path=/;" in tx


def test_legacy_tx_cookie_path_prefixed(app_client, based, monkeypatch):
    # COOKIE_SECURE=false (the suite default): the path is the browser-visible one, base included.
    operations = (access.CookieOperation("oidc_tx_fixture"),)
    monkeypatch.setattr(access, "start_oidc_login", lambda *args: access.OidcStart("/login", operations, "OTHER"))
    response = app_client.get("/api/auth/oidc/login", follow_redirects=False)
    header = response.headers["set-cookie"]
    assert header.startswith(f'oidc_tx_fixture{SUFFIX}=""') and "Path=/teamx/api/auth/oidc/" in header


class _Request:
    def __init__(self, cookies):
        self.cookies = cookies


def test_tx_cookies_of_other_instances_are_ignored(monkeypatch):
    other = "-" + hashlib.sha256(b"/teamy").hexdigest()[:12]
    cookies = {
        "oidc_tx_abcd1234": "root",
        f"oidc_tx_abcd1234{SUFFIX}": "teamx",
        f"oidc_tx_abcd1234{other}": "teamy",
        "access_token": "x",
    }
    assert auth.oidc_transaction_cookies(_Request(cookies)) == {"oidc_tx_abcd1234": "root"}
    set_base(monkeypatch, BASE)
    assert auth.oidc_transaction_cookies(_Request(cookies)) == {"oidc_tx_abcd1234": "teamx"}


@pytest.mark.parametrize(
    ("raw_path", "path", "expected_raw"),
    [
        # The base arrives percent-encoded and the rest holds a non-latin-1 character.
        (b"/team%78/r/%D0%BF", "/teamx/r/\u043f", b"/r/%D0%BF"),
        # An encoded slash stays encoded: it is part of a name, not a separator.
        (b"/teamx/r/a%2Fb", "/teamx/r/a/b", b"/r/a%2Fb"),
        (b"/team%78", "/teamx", b"/"),
        (b"/teamx/", "/teamx/", b"/"),
    ],
)
async def test_raw_path_keeps_its_own_encoding(raw_path, path, expected_raw):
    seen: dict = {}
    middleware = web_base.BasePathMiddleware(_redirecting_app(b"/x", seen), lambda: BASE)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        return None

    await middleware({"type": "http", "path": path, "raw_path": raw_path, "headers": []}, receive, send)
    assert seen["raw_path"] == expected_raw
    assert seen["path"] == path[len(BASE) :] or (seen["path"] == "/" and path.rstrip("/") == BASE)


async def test_unmatched_raw_path_is_left_as_received():
    seen: dict = {}
    middleware = web_base.BasePathMiddleware(_redirecting_app(b"/x", seen), lambda: BASE)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        return None

    # A proxy that decoded the path but forwarded a different raw form: never re-encode.
    scope = {"type": "http", "path": "/teamx/r/\u043f", "raw_path": b"/other/r", "headers": []}
    await middleware(scope, receive, send)
    assert seen["path"] == "/r/\u043f" and seen["raw_path"] == b"/other/r"


def test_encoded_base_and_unicode_reach_the_spa(app_client, based, spa_dir):
    # Through the real stack: no 500, the SPA index answers the deep link.
    response = app_client.get("/team%78/r/x/b/y/p/%D0%BF%2Fq")
    assert response.status_code == 200
    assert '<base href="/teamx/">' in response.text


@pytest.mark.parametrize("path", [BASE + "/index.html", "/index.html"])
def test_index_html_by_name_is_injected_too(app_client, based, spa_dir, path):
    response = app_client.get(path)
    assert response.status_code == 200
    assert '<head><base href="/teamx/"><meta name="asm-base-path" content="/teamx">' in response.text


def test_base_path_is_resolved_once(monkeypatch, based):
    calls = []
    original = config.resolve_base_path
    monkeypatch.setattr(config, "resolve_base_path", lambda: calls.append(1) or original())
    config.reset_base_path_cache()
    assert [config.base_path() for _ in range(3)] == [BASE] * 3
    assert len(calls) == 1
    monkeypatch.setenv("BASE_PATH", "/teamy")
    assert config.base_path() == BASE  # cached until startup (or a test) resets it
    config.reset_base_path_cache()
    assert config.base_path() == "/teamy"


# --- Security regressions: path guards hold in both forms --------------------------------


@pytest.mark.parametrize("path", [BASE + "/mcp", BASE + "/mcp/", "/mcp", "/mcp/"])
def test_mcp_kill_switch_under_base(app_client, based, monkeypatch, path):
    _mcp_disabled(monkeypatch)
    response = app_client.post(
        path,
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert response.status_code == 503
    assert response.json()["error"] == "MCP_DISABLED"


@pytest.mark.parametrize("prefix", [BASE, ""])
def test_upload_body_guard_under_base(app_client, based, prefix):
    # No session: the guard answers 401 before the body is read, in both forms.
    response = app_client.post(prefix + "/api/buckets/guard-bucket/upload", content=b"x" * 16)
    assert response.status_code == 401


@pytest.mark.parametrize("path", [BASE + "/mcp", BASE + "/mcp/"])
def test_mcp_body_guard_under_base(app_client, based, path):
    response = app_client.post(path, content=iter([b"{}"]), headers={"Content-Type": "application/json"})
    assert response.status_code == 411


@pytest.mark.parametrize("prefix", [BASE, ""])
@pytest.mark.parametrize("suffix", ["folders", "move", "move/preflight"])
def test_move_body_guard_under_base(app_client, based, prefix, suffix):
    from tests.test_main import login

    url = prefix + "/api/buckets/guard-bucket/" + suffix + "?role=Default"
    # No session: 401 before the body is read.
    assert app_client.post(url, content=b"{}").status_code == 401
    _, headers = login(app_client)
    response = app_client.post(url, content=b"x" * (256 * 1024 + 1), headers=headers)
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "BODY_TOO_LARGE"


@pytest.mark.parametrize("prefix", [BASE, ""])
def test_move_cleanup_guard_under_base(app_client, based, prefix):
    assert app_client.post(prefix + "/api/jobs/some-job/cleanup", content=b"{}").status_code == 401


def test_metrics_labels_base_free(app_client, based):
    from another_s3_manager.metrics import http_requests_total

    app_client.get(BASE + "/api/app-info")
    app_client.post(BASE + "/api/buckets/some-bucket/upload", content=b"x")
    labels = {sample.labels["path_template"] for metric in http_requests_total.collect() for sample in metric.samples}
    assert "/api/app-info" in labels and "/api/buckets/{bucket_name}/upload" in labels
    assert not any(label.startswith(BASE) for label in labels)


def test_mcp_initialize_under_base():
    from starlette.testclient import TestClient

    from tests.test_mcp_protocol import _build_protocol_test_app, _parse_sse_json

    app = web_base.BasePathMiddleware(_build_protocol_test_app(), lambda: BASE)
    with TestClient(app) as client:
        response = client.post(
            BASE + "/",
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "0.0.1"},
                },
            },
        )
    assert response.status_code == 200
    assert "instructions" in _parse_sse_json(response.text)["result"]


# --- Startup ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "env"), [("BASE_PATH", {}), ("ROOT_URL", {"ACCESS_KEY_ID": "AK", "SECRET_ACCESS_KEY": "SK-value"})]
)
def test_invalid_base_path_exits_naming_variable(monkeypatch, tmp_path, main_log, name, env):
    from tests.test_admin_password_sync import _fresh_main

    main = _fresh_main(monkeypatch, tmp_path)
    for key, value in {**env, name: "/api"}.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    critical = [r.getMessage() for r in main_log.records if r.levelno == logging.CRITICAL]
    assert critical == [f"{name}: must not start with /api: ASM serves that path itself"]


def test_invalid_base_path_exits_at_import(monkeypatch):
    import importlib

    import another_s3_manager.main as main

    monkeypatch.setenv("BASE_PATH", "/te am")
    with pytest.raises(SystemExit) as caught:
        importlib.reload(main)
    assert caught.value.code == 1
    monkeypatch.delenv("BASE_PATH")
    importlib.reload(main)


def _oidc_env(monkeypatch, public_url):
    monkeypatch.setenv("OIDC_ISSUER", "https://op.example")
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("PUBLIC_URL", public_url)


@pytest.mark.parametrize("public_url", ["https://asm.example", "https://asm.example/teamy", "https://asm.example/"])
def test_public_url_path_mismatch_refused(monkeypatch, tmp_path, main_log, public_url):
    from tests.test_admin_password_sync import _fresh_main

    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.setenv("BASE_PATH", BASE)
    _oidc_env(monkeypatch, public_url)
    with pytest.raises(SystemExit) as caught:
        main.run_startup_tasks()
    assert caught.value.code == 1
    critical = [r.getMessage() for r in main_log.records if r.levelno == logging.CRITICAL]
    assert critical == [
        "PUBLIC_URL must be https://asm.example/teamx when ASM is served under /teamx; "
        "register https://asm.example/teamx/api/auth/oidc/callback at the IdP"
    ]


def test_public_url_with_a_path_needs_a_base(monkeypatch, tmp_path, main_log):
    from tests.test_admin_password_sync import _fresh_main

    main = _fresh_main(monkeypatch, tmp_path)
    _oidc_env(monkeypatch, "https://asm.example/teamx")
    with pytest.raises(SystemExit):
        main.run_startup_tasks()
    critical = [r.getMessage() for r in main_log.records if r.levelno == logging.CRITICAL]
    assert critical == [
        "PUBLIC_URL must be https://asm.example when ASM is served under /; "
        "register https://asm.example/api/auth/oidc/callback at the IdP"
    ]


def test_matching_public_url_starts_and_logs_the_base(monkeypatch, tmp_path, main_log):
    from tests.test_admin_password_sync import _fresh_main

    main = _fresh_main(monkeypatch, tmp_path)
    monkeypatch.setenv("BASE_PATH", "teamx/")
    _oidc_env(monkeypatch, "https://asm.example/teamx/")
    with main_log.at_level(logging.INFO):
        main.run_startup_tasks()
    messages = [r.getMessage() for r in main_log.records]
    assert "serving under base path /teamx (from BASE_PATH)" in messages
    assert not [r for r in main_log.records if r.levelno == logging.CRITICAL]


def _subprocess_env(tmp_path, **extra):
    import os

    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("S3_", "OIDC_"))
        and key not in ("BASE_PATH", "ROOT_URL", "PUBLIC_URL", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY")
    }
    env.update(
        {
            "DATA_DIR": str(tmp_path),
            "S3_FILE_MANAGER_CONFIG": str(tmp_path / "config.json"),
            "JWT_SECRET_KEY": "test-secret-key",
            **extra,
        }
    )
    return env


def _run_python(code, env):
    import subprocess
    import sys

    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    return result.returncode, result.stdout + result.stderr


def test_import_refusal_text_survives_the_production_log_filter(tmp_path):
    # caplog bypasses logging_setup's redaction; the real process log must still name the variable.
    code, output = _run_python("import another_s3_manager.main", _subprocess_env(tmp_path, BASE_PATH="/api"))
    assert code == 1, output
    assert "BASE_PATH: must not start with /api: ASM serves that path itself" in output
    assert "redacted" not in output and "Traceback" not in output


def test_serve_public_url_refusal_text_survives_the_production_log_filter(tmp_path):
    env = _subprocess_env(
        tmp_path,
        BASE_PATH="/teamx",
        OIDC_ISSUER="https://op.example",
        OIDC_CLIENT_ID="asm",
        COOKIE_SECURE="true",
        PUBLIC_URL="https://asm.example",
    )
    code, output = _run_python("from another_s3_manager.main import serve; serve()", env)
    assert code == 1, output
    assert "PUBLIC_URL must be https://asm.example/teamx when ASM is served under /teamx" in output
    assert "redacted" not in output and "Traceback" not in output
