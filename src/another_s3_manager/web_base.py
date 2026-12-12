"""Serving ASM under a sub-path (ASM-86): the web adapter's one home for URL prefixing.

`BasePathMiddleware` is the outermost ASGI middleware. It accepts requests whether or not
the reverse proxy stripped the base path, hands the app the internal path (so every
`request.url.path` check — MCP kill switch, body guards, SPA catch-all — sees the same path
in both modes) and prefixes root-relative `Location` headers. FastAPI's `root_path` is not
used on purpose: it would leave the base inside `request.url.path` for unstripped requests
and let them bypass those path checks.

Stdlib and ASGI types only; the base path itself is resolved by `config.resolve_base_path`
and passed in by `main`.
"""

from collections.abc import Callable
from html import escape
from typing import Any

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
                raw = internal_path(raw_path.decode("latin-1"), base)
                scope["raw_path"] = (raw if raw is not None else stripped).encode("latin-1")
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
