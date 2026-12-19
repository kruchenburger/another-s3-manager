"""Storage endpoint policy. Only supplied names and addresses are inspected here."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import Literal, NamedTuple
from urllib.parse import urlsplit

from another_s3_manager.net import embedded_ipv4, normalized_ip

_DEFAULT_PORTS = {"http": 80, "https": 443}
_METADATA_IPS = frozenset(
    normalized_ip(ip)
    for ip in (
        "fd00:ec2::254",  # AWS EC2 instance metadata (IPv6)
        "fd00:ec2::23",  # AWS EKS Pod Identity agent (IPv6)
        "100.100.100.200",  # Alibaba Cloud instance metadata
        "fd20:ce::254",  # Google Cloud metadata server (IPv6)
        "fd00:c1::a9fe:a9fe",  # Oracle Cloud (OCI) instance metadata (IPv6)
    )
)
AddressClass = Literal["never-storage", "internal", "public"]
_STRICTNESS: dict[AddressClass, int] = {"public": 0, "internal": 1, "never-storage": 2}


class EndpointOrigin(NamedTuple):
    scheme: str
    host: str
    port: int

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{port}"


def endpoint_origin(url: str, *, origin_only: bool = False) -> EndpointOrigin:
    """Parse a role URL or a pathless operator entry, retaining the effective port."""
    if not isinstance(url, str) or re.search(r"[\x00-\x20\x7f\\?#]", url):
        raise ValueError("Invalid endpoint URL")
    parts = urlsplit(url)
    if (
        parts.scheme not in _DEFAULT_PORTS
        or not parts.hostname
        or "@" in parts.netloc
        or parts.netloc.endswith(":")
        or parts.port == 0
        or (origin_only and parts.path)
    ):
        raise ValueError("Invalid endpoint origin")

    if "[" in parts.netloc:
        if not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", parts.netloc):
            raise ValueError("Invalid IPv6 host")
        host = str(IPv6Address(parts.hostname))
    else:
        host = parts.hostname.lower().encode("idna").decode("ascii").removesuffix(".")
        labels = host.split(".")
        if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9_-]+", label) for label in labels):
            raise ValueError("Invalid host name")
        # A numeric final label can trigger resolver-specific IPv4 shorthand.
        if labels[-1].isdigit() or labels[-1].startswith("0x"):
            host = str(IPv4Address(host))
    return EndpointOrigin(parts.scheme, host, parts.port or _DEFAULT_PORTS[parts.scheme])


def displayed_endpoint(url: object) -> str:
    """A stored endpoint for output: as written if a role can use it, else only what can't hold a credential."""
    if not isinstance(url, str):
        return "<redacted>"
    try:
        endpoint_origin(url.strip())
        return url
    except ValueError:
        pass
    try:
        parts = urlsplit(url.strip())
        # An unescaped "/", "?" or "#" in a password ends the host part early: then the host is unknown.
        if "@" in parts.path + parts.query + parts.fragment:
            return "<redacted>"
        return str(endpoint_origin(f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"))
    except ValueError:
        return "<redacted>"


def _classify_ip(ip: IPv4Address | IPv6Address) -> AddressClass:
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip in _METADATA_IPS:
        return "never-storage"
    # Deprecated site-local fec0::/10 is still routed privately on some networks.
    if getattr(ip, "is_site_local", False):
        return "internal"
    return "public" if ip.is_global else "internal"


def classify_address(value: str) -> AddressClass:
    """Classify a literal IP, including a scoped or IPv4-mapped IPv6 address.

    NAT64, 6to4, Teredo and IPv4-compatible addresses also reach an embedded IPv4
    address, so the stricter class of the two wins.
    """
    ip = normalized_ip(value)
    return max((_classify_ip(ip), *map(_classify_ip, embedded_ipv4(ip))), key=_STRICTNESS.__getitem__)


def _literal_destination(host: str) -> AddressClass | None:
    try:
        return classify_address(host)
    except ValueError:
        return None  # An ordinary hostname needs resolution, which is forbidden on save.


def _known_destination(host: str) -> AddressClass | None:
    if host in {"metadata.google.internal", "metadata"}:
        return "never-storage"
    if host == "localhost" or host.endswith(".localhost"):
        return "internal"
    return _literal_destination(host)


def invalid_endpoint_message(name: str) -> str:
    return (
        f"Role '{name}': endpoint_url must be an http:// or https:// URL with a plain host name "
        "or IP address, without credentials, query or fragment."
    )


@dataclass(frozen=True)
class EndpointPolicy:
    # None means compatible mode. An empty set means strict mode with no exceptions.
    origins: frozenset[EndpointOrigin] | None

    @property
    def strict(self) -> bool:
        return self.origins is not None

    def listed(self, endpoint: EndpointOrigin, target: EndpointOrigin | None = None) -> bool:
        """Only the role's own origin can confer trust on a virtual-hosted bucket."""
        if self.origins is None or endpoint not in self.origins:
            return False
        return target is None or (
            target.scheme == endpoint.scheme
            and target.port == endpoint.port
            and (target.host == endpoint.host or target.host.endswith("." + endpoint.host))
        )

    def allows(self, destination: AddressClass, *, listed: bool) -> bool:
        return destination == "public" or (destination == "internal" and (listed or not self.strict))

    def request_refusal(
        self, endpoint: EndpointOrigin, target: EndpointOrigin, *, peer: str | None = None, proxied: bool = False
    ) -> str | None:
        """Decide from supplied facts only. Unknown names still need a peer check."""
        listed = self.listed(endpoint, target)
        if proxied and self.strict and not listed:
            return "proxy"
        destination = classify_address(peer) if peer is not None else _known_destination(target.host)
        if destination is not None and not self.allows(destination, listed=listed):
            return destination
        return None

    def validate_endpoint(self, name: str, url: str) -> None:
        """Check the facts available at save time without resolving a hostname."""
        try:
            origin = endpoint_origin(url)
        except ValueError:
            raise ValueError(invalid_endpoint_message(name)) from None
        destination = _known_destination(origin.host)
        if destination is None or self.allows(destination, listed=self.listed(origin)):
            return
        if destination == "never-storage":
            raise ValueError(
                f"Role '{name}': endpoint_url points at a link-local or cloud metadata address. "
                "ASM does not connect to those."
            )
        raise ValueError(
            f"Role '{name}': endpoint_url points at a private or loopback address that the operator has not allowed. "
            f"Ask the operator to add {origin} to ASM_ALLOWED_STORAGE_ORIGINS."
        )


def parse_endpoint_policy(value: str | None, *, compatible: bool = False) -> EndpointPolicy:
    """The operator's explicit list. `compatible` decides only when there is none: strict otherwise."""
    if not value:
        return EndpointPolicy(None if compatible else frozenset())
    if value.strip() == "none":
        return EndpointPolicy(frozenset())
    origins = set()
    for entry in value.split(","):
        entry = entry.strip()
        try:
            origin = endpoint_origin(entry, origin_only=True)
        except ValueError:
            # Never include credentials, query data or control characters in a startup log.
            safe = "<redacted>" if re.search(r"[@?#\x00-\x1f\x7f]", entry) else entry
            raise ValueError(
                f"ASM_ALLOWED_STORAGE_ORIGINS: '{safe}' is not an origin (expected http(s)://host[:port])."
            ) from None
        if _literal_destination(origin.host) == "never-storage":
            raise ValueError(
                f"ASM_ALLOWED_STORAGE_ORIGINS: '{entry}' is a link-local or metadata address and cannot be allowed."
            )
        origins.add(origin)
    return EndpointPolicy(frozenset(origins))
