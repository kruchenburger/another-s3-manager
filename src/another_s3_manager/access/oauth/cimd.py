"""Client ID Metadata Documents (CIMD): `client_id` syntax, the bounded fetch and validation (S7)."""

import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from urllib.parse import urlsplit

from another_s3_manager.access.oidc.discovery import OidcUnavailable, Outbound

from .settings import is_dns_host

logger = logging.getLogger("another_s3_manager.oauth")

MAX_CLIENT_ID_BYTES = 255
MAX_DOCUMENT_BYTES = 64 * 1024
MAX_REDIRECT_URIS = 10
SUCCESS_TTL = 3600.0
FAILURE_TTL = 60.0
CACHE_SIZE = 200
MAX_CONCURRENT_FETCHES = 4


@dataclass(frozen=True)
class _Profile:
    """The CIMD outbound profile: https only, every address global (no private-origin exemption)."""

    allow_http: bool = False
    private_origins: frozenset = frozenset()


PROFILE = _Profile()


class DocumentUnavailable(Exception):
    """Any fetch or validation failure; one uniform category (CLIENT_DOCUMENT_UNAVAILABLE)."""


@dataclass(frozen=True)
class Document:
    client_id: str
    redirect_uris: tuple[str, ...]
    client_name: str | None


_cache: "OrderedDict[str, tuple[float, Document | None]]" = OrderedDict()
_cache_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_CONCURRENT_FETCHES)
# Trusted hosts get their own slots: slow unknown hosts in `any` mode cannot starve them.
_trusted_slots = threading.BoundedSemaphore(2)
# Tests inject an httpx transport here; production always uses the pinned transport.
_transport = None
_clock = time.monotonic


def client_id_host(client_id) -> str | None:
    """The host of a syntactically valid CIMD `client_id`, else None.

    https, implicit port 443, a lower-case DNS host (no IP literal), a non-root path
    without dot-segments or encoded slashes, no userinfo, query or fragment, ≤255 bytes.
    """
    if not isinstance(client_id, str) or not client_id.isascii():
        return None
    if not 0 < len(client_id) <= MAX_CLIENT_ID_BYTES or not client_id.startswith("https://"):
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in client_id) or any(c in client_id for c in "\\?#@"):
        return None
    lowered = client_id.lower()
    if "%2f" in lowered or "%5c" in lowered or "%2e" in lowered:
        return None
    parts = urlsplit(client_id)
    host = parts.netloc
    if not is_dns_host(host):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    path = parts.path
    if len(path) < 2 or any(segment in (".", "..") for segment in path.split("/")):
        return None
    return host


def _download(url: str) -> dict:
    outbound = Outbound(PROFILE, _transport, max_bytes=MAX_DOCUMENT_BYTES, json_content_type=True)
    return outbound.json("GET", url, headers={"Accept": "application/json"})


def _validate(url: str, body: dict) -> Document:
    if body.get("client_id") != url:
        raise DocumentUnavailable("client_id_mismatch")
    uris = body.get("redirect_uris")
    if type(uris) is not list or not 1 <= len(uris) <= MAX_REDIRECT_URIS:
        raise DocumentUnavailable("redirect_uris")
    if any(not isinstance(uri, str) or len(uri.encode("utf-8")) > 2048 for uri in uris):
        raise DocumentUnavailable("redirect_uris")
    name = body.get("client_name")
    # logo_uri, client_uri, policy_uri, tos_uri and jwks_uri are never read, fetched or shown.
    return Document(url, tuple(uris), name if isinstance(name, str) else None)


def fetch(url: str, *, trusted: bool = False) -> Document:
    """The validated document for a syntactically valid `client_id` (cached), or DocumentUnavailable.

    Callers apply the client policy first: an untrusted host is never fetched in `known` mode.
    """
    now = _clock()
    with _cache_lock:
        cached = _cache.get(url)
        if cached is not None and cached[0] > now:
            _cache.move_to_end(url)
            if cached[1] is None:
                raise DocumentUnavailable("cached_failure")
            return cached[1]
    slots = _trusted_slots if trusted else _slots
    if not slots.acquire(blocking=False):
        raise DocumentUnavailable("busy")
    try:
        try:
            document = _validate(url, _download(url))
        except (OidcUnavailable, DocumentUnavailable) as error:
            logger.info(
                "mcp_oauth client document unavailable",
                extra={"event": "client_document", "result": "refused", "reason": str(error) or "upstream"},
            )
            _remember(url, None, FAILURE_TTL)
            raise DocumentUnavailable("unavailable") from None
        _remember(url, document, SUCCESS_TTL)
        return document
    finally:
        slots.release()


def _remember(url: str, document: Document | None, ttl: float) -> None:
    with _cache_lock:
        _cache[url] = (_clock() + ttl, document)
        _cache.move_to_end(url)
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)


def reset() -> None:
    """Forget cached documents (tests)."""
    with _cache_lock:
        _cache.clear()
