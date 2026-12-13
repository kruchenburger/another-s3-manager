"""The global request-body cap (_RequestBodyLimit, C-02).

FastAPI parses JSON and form bodies before auth and CSRF dependencies run, so every
body route needs a cap that applies before the route. These tests drive the real app
through raw ASGI so they can count how many body bytes were actually pulled off the
"socket": an oversized body must be refused without being drained.
"""

import asyncio
import importlib

import pytest

from tests.test_main import login

MIB = 1024 * 1024
CHUNK = 64 * 1024


def _main():
    import another_s3_manager.main as main

    importlib.reload(main)
    return main


async def _drive(app, method, path, headers, total_bytes, first=b""):
    """Send `total_bytes` of body in CHUNK pieces; return (status, body bytes consumed)."""
    consumed = {"bytes": 0}
    state = {"sent": 0}
    status = {}

    async def receive():
        remaining = total_bytes - state["sent"]
        if remaining <= 0:
            return {"type": "http.request", "body": b"", "more_body": False}
        size = min(CHUNK, remaining)
        body = (first + b" " * size)[:size] if state["sent"] == 0 else b" " * size
        state["sent"] += size
        consumed["bytes"] += size
        return {"type": "http.request", "body": body, "more_body": state["sent"] < total_bytes}

    async def send(message):
        if message["type"] == "http.response.start":
            status["code"] = message["status"]

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
        "client": ("1.2.3.4", 1234),
        "server": ("testserver", 80),
        "root_path": "",
    }
    await app(scope, receive, send)
    return status.get("code"), consumed["bytes"]


@pytest.mark.parametrize(
    ("method", "path", "content_type", "first"),
    [
        ("POST", "/api/config", "application/json", b"["),
        ("PUT", "/api/me/password", "application/json", b"{"),
        ("POST", "/api/me/tokens", "application/json", b"{"),
        ("PUT", "/api/admin/users/x/password", "application/json", b"{"),
        ("POST", "/api/login", "application/x-www-form-urlencoded", b"username="),
        ("POST", "/api/admin/users", "multipart/form-data; boundary=XB", b"--XB\r\n"),
    ],
)
def test_declared_oversize_refused_without_reading(method, path, content_type, first):
    main = _main()
    total = 4 * MIB
    status, consumed = asyncio.run(
        _drive(main.app, method, path, {"content-type": content_type, "content-length": str(total)}, total, first)
    )
    assert status == 413
    assert consumed == 0


@pytest.mark.parametrize("path", ["/api/config", "/api/login"])
def test_chunked_oversize_stops_at_cap(path):
    main = _main()
    total = 4 * MIB
    status, consumed = asyncio.run(
        _drive(
            main.app,
            "POST",
            path,
            {"content-type": "application/json", "transfer-encoding": "chunked"},
            total,
            b"[",
        )
    )
    assert status == 413
    # Reading stops at the first chunk past the cap, never the whole body.
    assert consumed <= main.REQUEST_BODY_MAX_BYTES + CHUNK


def test_under_reported_content_length_counts_real_bytes():
    main = _main()
    total = 4 * MIB
    status, consumed = asyncio.run(
        _drive(main.app, "POST", "/api/config", {"content-type": "application/json", "content-length": "10"}, total)
    )
    assert status == 413
    assert consumed <= main.REQUEST_BODY_MAX_BYTES + CHUNK


def test_oversize_answer_uses_app_error_shape(app_client):
    response = app_client.post("/api/login", content=b"u" * (2 * MIB), headers={"content-type": "text/plain"})
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body exceeds maximum allowed size of 1048576 bytes"}


def test_small_bodies_still_reach_routes(app_client):
    # Login (form) and a JSON route behind auth work as before under the cap.
    _, headers = login(app_client)
    response = app_client.put("/api/user/theme", json={"theme": "dark"}, headers=headers)
    assert response.status_code != 413
    assert app_client.get("/api/me").status_code == 200


def test_chunked_small_body_is_replayed_to_route(app_client):
    def chunks():
        yield b"username=admin"
        yield b"&password=admin123"

    login(app_client)  # resets bans and attempts
    app_client.cookies.clear()
    response = app_client.post(
        "/api/login", content=chunks(), headers={"content-type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 200


def test_dedicated_guards_keep_their_own_limits(app_client):
    main = _main()
    # Upload and /mcp POST are owned by their guards (Content-Length against larger caps).
    assert main._has_dedicated_body_guard("POST", "/api/buckets/b/upload")
    assert main._has_dedicated_body_guard("POST", "/mcp")
    assert main._has_dedicated_body_guard("POST", "/mcp/")
    assert main._has_dedicated_body_guard("POST", "/api/buckets/b/move/preflight")
    assert main._has_dedicated_body_guard("POST", "/api/jobs/j/cleanup")
    assert not main._has_dedicated_body_guard("POST", "/api/config")
    assert not main._has_dedicated_body_guard("GET", "/mcp/")
    assert not main._has_dedicated_body_guard("PUT", "/api/buckets/b/upload")


def test_upload_body_above_global_cap_is_not_refused_by_it(app_client, moto_s3):
    _, headers = login(app_client)
    moto_s3.create_bucket(Bucket="guard-bucket")
    # 2 MiB is under max_file_size: the global 1 MiB cap must not apply to uploads.
    response = app_client.post(
        "/api/buckets/guard-bucket/upload",
        data={"role": "Default", "key": "big.bin"},
        files={"file": ("big.bin", b"a" * (2 * MIB), "application/octet-stream")},
        headers=headers,
    )
    assert response.status_code == 200
