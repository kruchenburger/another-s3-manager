"""Client kinds (known, unknown, configured) and the client policy (D1, S3)."""

import unicodedata
from dataclasses import dataclass

from another_s3_manager.access.errors import OAuthError

from . import cimd, redirects
from .settings import CONFIGURED_CLIENT_ID, OAuthSettings

MAX_NAME = 100
# Bidi embeddings/overrides/isolates and marks: displayed text must read as stored.
_BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


@dataclass(frozen=True)
class Client:
    client_id: str
    kind: str  # known | unknown | configured
    name: str
    redirect_uris: tuple[str, ...]
    host: str | None  # the CIMD host; None for configured clients


def clean_name(value, fallback: str) -> str:
    """Untrusted display text: control, format and bidi characters stripped, at most 100 characters."""
    if not isinstance(value, str):
        return fallback[:MAX_NAME]
    text = "".join(
        " " if c.isspace() else c for c in value if c not in _BIDI and unicodedata.category(c) not in ("Cc", "Cf")
    )
    text = " ".join(text.split())[:MAX_NAME].strip()
    return text or fallback[:MAX_NAME]


def syntax_ok(client_id) -> bool:
    """The cheap `client_id` check that runs before any lookup or fetch."""
    if isinstance(client_id, str) and client_id.startswith("adm_"):
        return CONFIGURED_CLIENT_ID.fullmatch(client_id) is not None
    return cimd.client_id_host(client_id) is not None


def policy_kind(client_id: str, settings: OAuthSettings) -> str | None:
    """The kind the current policy gives this client, without any fetch; None when not allowed."""
    if client_id.startswith("adm_"):
        return "configured" if client_id in settings.clients else None
    host = cimd.client_id_host(client_id)
    if host is None or settings.clients_allowed == "configured":
        return None
    if host in settings.trusted_client_hosts:
        return "known"
    return "unknown" if settings.clients_allowed == "any" else None


def still_allowed(client_id: str, stored_kind: str, settings: OAuthSettings) -> bool:
    """Condition 8 of the validity check: the grant's client passes the current policy.

    A grant stays valid while its kind is unchanged; an `unknown` client whose host became
    trusted keeps its (loopback-only) grant. Anything else counts as tightened (S4.2).
    """
    current = policy_kind(client_id, settings)
    return current == stored_kind or (stored_kind == "unknown" and current == "known")


def resolve(client_id: str, settings: OAuthSettings) -> Client:
    """Apply the policy before any fetch, then load the client's metadata (config or CIMD)."""
    kind = policy_kind(client_id, settings)
    if kind is None:
        raise OAuthError("CLIENT_NOT_ALLOWED", "This app is not allowed to connect to this server.")
    if kind == "configured":
        entry = settings.clients[client_id]
        return Client(client_id, kind, clean_name(entry.name, client_id), entry.redirect_uris, None)
    host = cimd.client_id_host(client_id)
    try:
        document = cimd.fetch(client_id, trusted=kind == "known")
    except cimd.DocumentUnavailable:
        raise OAuthError("CLIENT_DOCUMENT_UNAVAILABLE", "The app's description could not be loaded.") from None
    trusted = kind == "known"
    usable = tuple(uri for uri in document.redirect_uris if redirects.allowed_for_cimd(uri, host, trusted=trusted))
    return Client(client_id, kind, clean_name(document.client_name, host), usable, host)


def redirect_allowed(client: Client, redirect_uri) -> bool:
    """Exact match against the client's registered URIs (loopback port excepted).

    An `unknown` client may redirect only to this computer (S3).
    """
    parsed = redirects.parse(redirect_uri)
    if parsed is None or (client.kind == "unknown" and not parsed.is_loopback):
        return False
    return any(redirects.matches(redirect_uri, registered) for registered in client.redirect_uris)


def label_host(client_id: str, kind: str) -> str:
    """The host logged and shown for a client: the CIMD host, or the configured id."""
    return client_id if kind == "configured" else (cimd.client_id_host(client_id) or "")
