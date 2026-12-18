"""Client ID Metadata Document fetches through the SSRF-safe outbound profile (spec 5.2, S7)."""

import json
import socket

import httpx
import pytest

from another_s3_manager.access.oauth import cimd
from another_s3_manager.access.oidc import discovery

CLIENT_ID = "https://claude.ai/oauth/client"
DOCUMENT = {"client_id": CLIENT_ID, "client_name": "Claude", "redirect_uris": ["https://claude.ai/api/callback"]}


def _resolve_to(monkeypatch, address):
    def resolve(host, port, deadline):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    monkeypatch.setattr(discovery, "resolve_dns", resolve)


def _serve(monkeypatch, handler):
    calls = []

    def recorded(request):
        calls.append(request)
        return handler(request)

    monkeypatch.setattr(cimd, "_transport", httpx.MockTransport(recorded))
    return calls


def _json(body, **headers):
    return lambda request: httpx.Response(
        200, content=json.dumps(body).encode(), headers={"content-type": "application/json", **headers}
    )


def test_valid_document_is_fetched_and_cached(monkeypatch):
    _resolve_to(monkeypatch, "93.184.216.34")
    calls = _serve(monkeypatch, _json(DOCUMENT))
    document = cimd.fetch(CLIENT_ID)
    assert document.redirect_uris == ("https://claude.ai/api/callback",) and document.client_name == "Claude"
    cimd.fetch(CLIENT_ID)
    assert len(calls) == 1
    assert calls[0].headers["accept-encoding"] == "identity"


@pytest.mark.parametrize("address", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"])
def test_private_destinations_are_never_contacted(monkeypatch, address):
    _resolve_to(monkeypatch, address)
    calls = _serve(monkeypatch, _json(DOCUMENT))
    with pytest.raises(cimd.DocumentUnavailable):
        cimd.fetch(CLIENT_ID)
    assert calls == []


@pytest.mark.parametrize(
    "handler",
    [
        lambda request: httpx.Response(302, headers={"location": "https://claude.ai/other"}),
        lambda request: httpx.Response(404, content=b"{}", headers={"content-type": "application/json"}),
        _json({**DOCUMENT, "padding": "x" * (64 * 1024)}),
        lambda request: httpx.Response(
            200, content=json.dumps(DOCUMENT).encode(), headers={"content-type": "text/html"}
        ),
        _json(DOCUMENT, **{"content-encoding": "gzip"}),
        lambda request: httpx.Response(200, content=b"[1, 2]", headers={"content-type": "application/json"}),
        _json({**DOCUMENT, "client_id": "https://claude.ai/someone-else"}),
        _json({**DOCUMENT, "redirect_uris": []}),
        _json({**DOCUMENT, "redirect_uris": ["https://claude.ai/cb"] * 11}),
    ],
    ids=[
        "redirect",
        "status",
        "over-64KiB",
        "content-type",
        "compressed",
        "not-an-object",
        "client-id-mismatch",
        "no-redirects",
        "too-many-redirects",
    ],
)
def test_refused_responses(monkeypatch, handler):
    _resolve_to(monkeypatch, "93.184.216.34")
    _serve(monkeypatch, handler)
    with pytest.raises(cimd.DocumentUnavailable):
        cimd.fetch(CLIENT_ID)


def test_timeout_is_refused_and_the_failure_is_cached(monkeypatch):
    _resolve_to(monkeypatch, "93.184.216.34")

    def slow(request):
        raise httpx.ReadTimeout("timed out", request=request)

    calls = _serve(monkeypatch, slow)
    with pytest.raises(cimd.DocumentUnavailable):
        cimd.fetch(CLIENT_ID)
    with pytest.raises(cimd.DocumentUnavailable):
        cimd.fetch(CLIENT_ID)
    assert len(calls) == 1


def test_busy_unknown_hosts_do_not_starve_trusted_ones(monkeypatch):
    _resolve_to(monkeypatch, "93.184.216.34")
    _serve(monkeypatch, _json(DOCUMENT))
    for _ in range(cimd.MAX_CONCURRENT_FETCHES):
        assert cimd._slots.acquire(blocking=False)
    try:
        with pytest.raises(cimd.DocumentUnavailable):
            cimd.fetch("https://tool.example.org/client")
        assert cimd.fetch(CLIENT_ID, trusted=True).client_id == CLIENT_ID
    finally:
        for _ in range(cimd.MAX_CONCURRENT_FETCHES):
            cimd._slots.release()
