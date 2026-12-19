"""`mcp_oauth` settings: one validated, immutable view of the config object plus the environment."""

import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from another_s3_manager.access.oidc.settings import env_boolean
from another_s3_manager.access.oidc.settings import public_url as normalized_public_url
from another_s3_manager.access.policies import personal_tokens_policy

from . import redirects

SCOPES = ("mcp:read", "mcp:write")
CLIENTS_ALLOWED = ("known", "any", "configured")
DEFAULT_TRUSTED_CLIENT_HOSTS = ("claude.ai", "vscode.dev", "chatgpt.com")
SETTING_NAMES = frozenset(
    {
        "enabled",
        "clients_allowed",
        "trusted_client_hosts",
        "clients",
        "grant_days",
        "access_token_minutes",
        "recent_sign_in_minutes",
        "allow_admin_accounts",
        "personal_tokens",
    }
)
_CLIENT_KEYS = frozenset({"id", "name", "redirect_uris"})
CONFIGURED_CLIENT_ID = re.compile(r"adm_[a-z0-9_-]{1,40}")
# A lower-case DNS name with at least one dot; never an IP literal (checked separately).
DNS_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
_LOOPBACK_PUBLIC_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]"})
_RANGES = {"grant_days": (1, 30, 7), "access_token_minutes": (5, 240, 60), "recent_sign_in_minutes": (5, 60, 15)}


@dataclass(frozen=True)
class ConfiguredClient:
    client_id: str
    name: str
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True)
class OAuthSettings:
    enabled: bool
    public_url: str
    clients_allowed: str
    trusted_client_hosts: frozenset[str]
    clients: dict
    grant_days: int
    access_token_minutes: int
    recent_sign_in_minutes: int
    allow_admin_accounts: bool

    @property
    def resource(self) -> str:
        """The one canonical resource (RFC 8707 audience)."""
        return self.public_url + "/mcp"

    @property
    def public_path(self) -> str:
        return urlsplit(self.public_url).path


def is_dns_host(value) -> bool:
    if not isinstance(value, str) or not DNS_HOST.fullmatch(value):
        return False
    # "1.2.3.4" matches the label grammar; a numeric last label is never a DNS name here.
    return not value.rsplit(".", 1)[-1].isdigit()


def _integer(section, key):
    low, high, default = _RANGES[key]
    value = section.get(key, default)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"mcp_oauth.{key} must be an integer from {low} to {high}")
    return value


def _clients(section):
    raw = section.get("clients", [])
    if type(raw) is not list:
        raise ValueError("mcp_oauth.clients must be an array")
    clients = {}
    for index, entry in enumerate(raw):
        where = f"mcp_oauth.clients[{index}]"
        if type(entry) is not dict or set(entry) - _CLIENT_KEYS:
            raise ValueError(f"{where} must be an object with id, name and redirect_uris")
        client_id = entry.get("id")
        if not isinstance(client_id, str) or not CONFIGURED_CLIENT_ID.fullmatch(client_id):
            raise ValueError(f"{where}.id must match adm_[a-z0-9_-]{{1,40}}")
        if client_id in clients:
            raise ValueError(f"{where}.id {client_id} is listed twice")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 100:
            raise ValueError(f"{where}.name must be a non-empty string of at most 100 characters")
        uris = entry.get("redirect_uris")
        if type(uris) is not list or not 1 <= len(uris) <= 10:
            raise ValueError(f"{where}.redirect_uris must list 1 to 10 URIs")
        for position, uri in enumerate(uris):
            problem = redirects.configured_uri_problem(uri)
            if problem:
                raise ValueError(f"{where}.redirect_uris[{position}] {problem}")
        clients[client_id] = ConfiguredClient(client_id, name.strip(), tuple(uris))
    return clients


def _public_url(raw):
    if not raw:
        raise ValueError("mcp_oauth.enabled requires PUBLIC_URL")
    try:
        value = normalized_public_url(raw, allow_http=True)
    except ValueError:
        raise ValueError("PUBLIC_URL is not a valid URL for MCP OAuth") from None
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    if parsed.scheme.lower() == "http" and host not in _LOOPBACK_PUBLIC_HOSTS:
        raise ValueError("MCP OAuth requires an https PUBLIC_URL (plain http only on localhost)")
    from another_s3_manager import config  # lazy: config imports Access

    if parsed.path != config.base_path():
        raise ValueError("MCP OAuth requires PUBLIC_URL to carry exactly the base path ASM is served under")
    return value


def mcp_oauth_settings(config: dict) -> OAuthSettings:
    """Validate `mcp_oauth` and the environment; ValueError makes it the invalid-config path.

    `MCP_OAUTH_ENABLED` (true/false) wins over the file. Enabled requires PUBLIC_URL,
    not OIDC. The personal-token policy is validated here too (it is read even when off).
    """
    section = config.get("mcp_oauth", {})
    if type(section) is not dict:
        raise ValueError("mcp_oauth must be an object")
    unknown = set(section) - SETTING_NAMES
    if unknown:
        raise ValueError(f"Unsupported mcp_oauth setting: {sorted(unknown)[0]}")
    personal_tokens_policy(config)
    file_enabled = section.get("enabled", False)
    if type(file_enabled) is not bool:
        raise ValueError("mcp_oauth.enabled must be true or false")
    enabled = env_boolean("MCP_OAUTH_ENABLED", file_enabled)
    mode = section.get("clients_allowed", "known")
    if mode not in CLIENTS_ALLOWED:
        raise ValueError("mcp_oauth.clients_allowed must be known, any or configured")
    hosts = section.get("trusted_client_hosts", list(DEFAULT_TRUSTED_CLIENT_HOSTS))
    if type(hosts) is not list or any(not is_dns_host(host) for host in hosts):
        raise ValueError("mcp_oauth.trusted_client_hosts must list lower-case host names")
    allow_admins = section.get("allow_admin_accounts", True)
    if type(allow_admins) is not bool:
        raise ValueError("mcp_oauth.allow_admin_accounts must be true or false")
    settings = OAuthSettings(
        enabled=enabled,
        public_url=_public_url(os.environ.get("PUBLIC_URL", "").strip()) if enabled else "",
        clients_allowed=mode,
        trusted_client_hosts=frozenset(hosts),
        clients=_clients(section),
        grant_days=_integer(section, "grant_days"),
        access_token_minutes=_integer(section, "access_token_minutes"),
        recent_sign_in_minutes=_integer(section, "recent_sign_in_minutes"),
        allow_admin_accounts=allow_admins,
    )
    return settings


def available(settings: OAuthSettings, config: dict) -> bool:
    """OAuth answers at all: enabled and MCP enabled (spec 3.8)."""
    return settings.enabled and bool(config.get("mcp_enabled", True))
