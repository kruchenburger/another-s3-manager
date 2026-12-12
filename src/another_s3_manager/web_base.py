"""Serving ASM under a sub-path (ASM-86): the web adapter's one home for URL prefixing.

`BasePathMiddleware` is the outermost ASGI middleware. It accepts requests whether or not
the reverse proxy stripped the base path, hands the app the internal path (so every
`request.url.path` check — MCP kill switch, body guards, SPA catch-all — sees the same path
in both modes) and prefixes root-relative `Location` headers. FastAPI's `root_path` is not
used on purpose: it would leave the base inside `request.url.path` for unstripped requests
and let them bypass those path checks.

Stdlib and ASGI types only; the base path itself is resolved by `config.base_path` and
passed in by `main` (and by `logging_setup`, which reuses `internal_path`).
"""

from collections.abc import Callable
from html import escape
from typing import Any
from urllib.parse import unquote

Scope = dict[str, Any]
Message = dict[str, Any]


def internal_path(path: str, base: str) -> str | None:
    """The app path for a browser-visible path that carries the base; None when it does not."""
    if not base:
        return None
    if path == base:
        return "/"
    if path.startswith(base + "/"):
        return path[len(base) :]
    return None


def _internal_raw_path(raw_path: bytes, base: str) -> bytes | None:
    """`raw_path` without the base, keeping its own percent-encoding (a `%2F` stays `%2F`).

    The base may arrive percent-encoded (`/team%78` for `/teamx`), so the raw prefix is
    matched segment by segment against the base: real "/" separators are never encoded,
    and every base character is unreserved. None when the raw path does not carry the base.
    """
    raw = raw_path.decode("latin-1")
    base_segments = base[1:].split("/")
    parts = raw[1:].split("/") if raw.startswith("/") else []
    count = len(base_segments)
    if len(parts) < count or [unquote(part) for part in parts[:count]] != base_segments:
        return None
    rest = parts[count:]
    return ("/" + "/".join(rest)).encode("latin-1") if rest else b"/"


def external_path(path: str, base: str) -> str:
    """The browser-visible URL for a root-relative app path (base + path); anything else unchanged."""
    if base and path.startswith("/") and not path.startswith("//"):
        return base + path
    return path


def inject_base(html: str, base: str) -> str:
    """Insert `<base href>` and the base-path meta right after `<head>`, always.

    The SPA is built with relative asset URLs, so `<base href="/">` (no base) is still
    needed for deep links such as /r/x/b/y/p/a/b to resolve `./assets/...` correctly.
    """
    tags = f'<base href="{escape(base, quote=True)}/"><meta name="asm-base-path" content="{escape(base, quote=True)}">'
    index = html.find("<head>")
    if index < 0:
        return tags + html
    index += len("<head>")
    return html[:index] + tags + html[index:]


class BasePathMiddleware:
    """Strip an optional base-path prefix from requests and prefix root-relative redirects."""

    def __init__(self, app: Callable, base_path: Callable[[], str]) -> None:
        self.app = app
        self._base_path = base_path

    async def __call__(self, scope: Scope, receive: Callable, send: Callable) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        base = self._base_path()
        if not base:
            await self.app(scope, receive, send)
            return

        stripped = internal_path(scope.get("path", ""), base)
        if stripped is not None:
            # A copy: uvicorn's access log keeps the path as received.
            scope = dict(scope)
            scope["path"] = stripped
            raw_path = scope.get("raw_path")
            if isinstance(raw_path, bytes):
                # Never re-encode the decoded path: it may hold non-latin-1 characters and
                # has already turned %2F into "/". An unmatched raw path is left as received.
                raw = _internal_raw_path(raw_path, base)
                if raw is not None:
                    scope["raw_path"] = raw
        prefix = base.encode("latin-1")

        async def send_with_prefixed_location(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.get("headers") or []
                if any(name.lower() == b"location" for name, _ in headers):
                    message = dict(message)
                    message["headers"] = [
                        (
                            name,
                            prefix + value
                            if name.lower() == b"location" and value.startswith(b"/") and not value.startswith(b"//")
                            else value,
                        )
                        for name, value in headers
                    ]
            await send(message)

        await self.app(scope, receive, send_with_prefixed_location)
