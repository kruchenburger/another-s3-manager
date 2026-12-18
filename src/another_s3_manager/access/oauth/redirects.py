"""Redirect URIs: parsing, exact matching (RFC 8252 loopback ports) and private-scheme validation."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_URI_BYTES = 2048
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*")
_HOST_CHARS = re.compile(r"[A-Za-z0-9._~-]+")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "[::1]", "localhost"})
_DEFAULT_PORTS = {"https": 443, "http": 80}
# Never a redirect target: script, local content or sockets (S10). http only on loopback.
DENIED_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob", "about", "ws", "wss"})


@dataclass(frozen=True)
class Uri:
    scheme: str
    host: str
    port: int | None
    path: str
    query: str

    @property
    def canonical(self) -> str:
        port = f":{self.port}" if self.port is not None else ""
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.host}{port}{self.path}{query}"

    @property
    def is_loopback(self) -> bool:
        return self.scheme == "http" and self.host in _LOOPBACK_HOSTS


def parse(uri) -> Uri | None:
    """A normalized URI (lower-case scheme and host, default port dropped), or None when refused.

    Refused: non-strings, over 2048 bytes, control characters or spaces, backslashes,
    fragments, userinfo, a missing or malformed authority, and anything not in `scheme://` form.
    """
    if not isinstance(uri, str) or not uri or len(uri.encode("utf-8")) > MAX_URI_BYTES:
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in uri) or "\\" in uri or "#" in uri:
        return None
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if not _SCHEME.fullmatch(scheme) or not uri[len(parts.scheme) :].startswith("://"):
        return None
    netloc = parts.netloc
    if not netloc or "@" in netloc or netloc.endswith(":"):
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    if netloc.startswith("["):
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None
        host = f"[{host.lower()}]"
    elif not _HOST_CHARS.fullmatch(host):
        return None
    host = host.lower()
    if port is not None and port == _DEFAULT_PORTS.get(scheme):
        port = None
    return Uri(scheme, host, port, parts.path, parts.query)


def matches(requested: str, registered: str) -> bool:
    """Exact full-URI match after normalization; only a loopback port may differ (RFC 8252 §7.3)."""
    asked, known = parse(requested), parse(registered)
    if asked is None or known is None:
        return False
    if asked.is_loopback and known.is_loopback:
        return (asked.scheme, asked.host, asked.path, asked.query) == (
            known.scheme,
            known.host,
            known.path,
            known.query,
        )
    return asked.canonical == known.canonical


def allowed_for_cimd(uri: str, client_host: str, *, trusted: bool) -> bool:
    """A CIMD document's redirect: loopback, or (trusted host only) https on the client's own host."""
    parsed = parse(uri)
    if parsed is None:
        return False
    if parsed.is_loopback:
        return True
    return trusted and parsed.scheme == "https" and parsed.host == client_host


def configured_uri_problem(uri) -> str | None:
    """Why an admin-declared redirect URI is refused at config load, or None (S10)."""
    parsed = parse(uri)
    if parsed is None:
        return "is not a valid absolute URI (no fragment, userinfo, spaces or backslashes)"
    if parsed.scheme == "https" or parsed.is_loopback:
        return None
    if parsed.scheme == "http":
        return "may use http only on 127.0.0.1, [::1] or localhost"
    if parsed.scheme in DENIED_SCHEMES:
        return f"uses the refused scheme {parsed.scheme}"
    if "." not in parsed.host:
        return "must use a reverse-domain private scheme such as cursor://anysphere.cursor-mcp/callback"
    return None


def display_host(uri: str) -> str:
    """What the consent screen and the grant show: the https host, `loopback` for this computer,
    or `scheme://` for a private-use scheme.

    A private scheme goes to whichever local app registered it, so its authority part
    (`anysphere.cursor-mcp`) proves nothing and is not shown. A host never contains `://`.
    """
    parsed = parse(uri)
    if parsed is None:
        return ""
    if parsed.is_loopback:
        return "loopback"
    return parsed.host if parsed.scheme == "https" else f"{parsed.scheme}://"


def with_query(uri: str, params: dict) -> str:
    """The stored, validated redirect URI plus response parameters (S10: never another URI)."""
    from urllib.parse import urlencode

    pairs = {key: value for key, value in params.items() if value is not None}
    return uri + ("&" if urlsplit(uri).query else ("" if uri.endswith("?") else "?")) + urlencode(pairs)
