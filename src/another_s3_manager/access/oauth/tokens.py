"""MCP OAuth token formats (spec 6.2, S8).

Access tokens are never stored: `as3m_oat_` + base64url(grant_id ‖ iat ‖ exp ‖ MAC), the
MAC being HMAC-SHA256 under HKDF(JWT secret, "asm-mcp-oauth-access-v1") over the prefix,
the three integers and the canonical resource. `iat` (microseconds) lets the refresh rule
tell an access token issued with the current refresh token (spec 6.3). Refresh tokens are
`as3m_ort_` + 43 random characters; only SHA-256 of the full string, prefix included, is
stored. Prefixes, checks and columns differ, so neither kind passes the other's path.
"""

import base64
import binascii
import hashlib
import hmac
import secrets
import struct

from another_s3_manager.access.sessions import get_jwt_secret_key

ACCESS_PREFIX = "as3m_oat_"
REFRESH_PREFIX = "as3m_ort_"
_INFO = b"asm-mcp-oauth-access-v1"
_BODY = struct.Struct(">QQQ")
_MAC_BYTES = 32
ACCESS_TOKEN_LENGTH = len(ACCESS_PREFIX) + 75  # 56 bytes, base64url without padding
_ENCODED_LENGTH = ACCESS_TOKEN_LENGTH
_REFRESH_LENGTH = len(REFRESH_PREFIX) + 43


def _key() -> bytes:
    # HKDF-SHA256 (RFC 5869), zero salt, one 32-byte output block.
    prk = hmac.new(b"\0" * 32, get_jwt_secret_key().encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(prk, _INFO + b"\x01", hashlib.sha256).digest()


def _mac(body: bytes, resource: str) -> bytes:
    return hmac.new(_key(), ACCESS_PREFIX.encode() + body + resource.encode("utf-8"), hashlib.sha256).digest()


def mint_access(grant_id: int, issued_at_us: int, expires_at: int, resource: str) -> str:
    body = _BODY.pack(grant_id, issued_at_us, expires_at)
    return ACCESS_PREFIX + base64.urlsafe_b64encode(body + _mac(body, resource)).rstrip(b"=").decode("ascii")


def parse_access(token, resource: str) -> tuple[int, int, int] | None:
    """(grant_id, iat_us, exp) when the MAC verifies for this resource; expiry is the caller's check."""
    if not isinstance(token, str) or len(token) != _ENCODED_LENGTH or not token.startswith(ACCESS_PREFIX):
        return None
    encoded = token[len(ACCESS_PREFIX) :]
    if not encoded.isascii() or any(c not in _B64URL for c in encoded):
        return None
    try:
        raw = base64.urlsafe_b64decode(encoded + "=")
    except (binascii.Error, ValueError):
        return None
    body, mac = raw[: _BODY.size], raw[_BODY.size :]
    if len(mac) != _MAC_BYTES or not hmac.compare_digest(mac, _mac(body, resource)):
        return None
    return _BODY.unpack(body)


_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def new_refresh() -> tuple[str, str]:
    plaintext = REFRESH_PREFIX + secrets.token_urlsafe(32)
    return plaintext, refresh_hash(plaintext)


def refresh_hash(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def looks_like_refresh(token) -> bool:
    return isinstance(token, str) and len(token) == _REFRESH_LENGTH and token.startswith(REFRESH_PREFIX)
