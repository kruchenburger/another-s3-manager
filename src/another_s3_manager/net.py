"""IP normalization and bounded name lookup for outbound checks."""

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

_dns_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="storage-dns")
_dns_slots = threading.BoundedSemaphore(4)


def resolve(host: str, port: int, *, timeout: float) -> list[str]:
    """Bound presign DNS independently of OIDC, including abandoned lookups."""
    deadline = time.monotonic() + timeout
    if not _dns_slots.acquire(blocking=False):
        raise TimeoutError("DNS workers busy")
    try:
        future = _dns_pool.submit(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    except RuntimeError:
        _dns_slots.release()
        raise OSError("DNS workers unavailable") from None
    # A timeout does not stop getaddrinfo. Retain the slot until the worker exits.
    future.add_done_callback(lambda _: _dns_slots.release())
    answers = future.result(timeout=max(0, deadline - time.monotonic()))
    return [answer[4][0] for answer in answers]


def normalized_ip(value):
    address = ipaddress.ip_address(value.split("%", 1)[0])
    return address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address


# RFC 6052 well-known and RFC 8215 local-use NAT64 prefixes carry IPv4 in the last 32 bits.
_NAT64_PREFIXES = (ipaddress.IPv6Network("64:ff9b::/96"), ipaddress.IPv6Network("64:ff9b:1::/48"))
# Deprecated IPv4-compatible form (RFC 4291). :: and ::1 are not translations.
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")


def embedded_ipv4(address) -> tuple[ipaddress.IPv4Address, ...]:
    """IPv4 addresses that a translator or tunnel may reach for this IPv6 address.

    Pass the result of normalized_ip(); IPv4-mapped addresses are already unwrapped there.
    """
    if not isinstance(address, ipaddress.IPv6Address):
        return ()
    found = []
    if any(address in prefix for prefix in _NAT64_PREFIXES) or (address in _IPV4_COMPATIBLE and int(address) > 1):
        found.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    if address.sixtofour is not None:
        found.append(address.sixtofour)
    if address.teredo is not None:
        found.extend(address.teredo)  # (server, client); the caller keeps the stricter one.
    return tuple(found)
