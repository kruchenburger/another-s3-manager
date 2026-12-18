"""Pending authorization requests and codes, in memory only (spec 6.1, C5).

ASM runs one process per database, so one lock-guarded store is correct. A restart
loses requests and codes (the person starts again from the app). No anonymous request
ever writes to the database. Only SHA-256 digests of request IDs, binding values and
codes are kept as keys or fields. Caps refuse new entries; nothing is ever evicted (S6).
"""

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field, replace

REQUEST_TTL = 600.0
CODE_TTL = 60.0
# A redeemed code is remembered this long so a second redemption revokes its grant.
USED_CODE_RETENTION = 600.0
MAX_PENDING = 500
MAX_CODES = 500


class StoreFull(Exception):
    """The cap is reached: refuse (BUSY), never evict."""


class RequestRefused(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PendingRequest:
    binding_hash: str
    client_id: str
    client_kind: str
    client_name: str
    redirect_uri: str
    state: str | None
    code_challenge: str
    expires_at: float
    decided: bool = False


@dataclass
class PendingCode:
    """Everything the token endpoint needs to create the grant, bound at the decision."""

    request: PendingRequest
    user_id: int
    auth_generation: str
    session_epoch: int
    amr: str
    scope: str
    expires_at: float
    used: bool = False
    grant_id: int | None = None
    reused: bool = False
    retain_until: float = field(default=0.0)


class Store:
    def __init__(self, clock=time.monotonic) -> None:
        self._lock = threading.Lock()
        self._requests: dict[str, PendingRequest] = {}
        self._codes: dict[str, PendingCode] = {}
        self._clock = clock

    def _purge(self, now: float) -> None:
        for key in [k for k, r in self._requests.items() if r.expires_at <= now]:
            del self._requests[key]
        for key in [k for k, c in self._codes.items() if max(c.expires_at, c.retain_until) <= now]:
            del self._codes[key]

    def add_request(self, request: PendingRequest) -> str:
        """Store a request (its `expires_at` is overwritten) and return its raw ID (32 random bytes)."""
        request_id = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._purge(now)
            if len(self._requests) >= MAX_PENDING:
                raise StoreFull()
            self._requests[digest(request_id)] = replace(request, expires_at=now + REQUEST_TTL)
        return request_id

    def _checked(self, request_id, binding) -> tuple[str, PendingRequest]:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise RequestRefused("OAUTH_REQUEST_EXPIRED")
        key = digest(request_id)
        request = self._requests.get(key)
        if request is None or request.expires_at <= self._clock():
            raise RequestRefused("OAUTH_REQUEST_EXPIRED")
        if not isinstance(binding, str) or not hmac.compare_digest(digest(binding), request.binding_hash):
            raise RequestRefused("OAUTH_OTHER_BROWSER")
        if request.decided:
            raise RequestRefused("OAUTH_REQUEST_DECIDED")
        return key, request

    def peek(self, request_id, binding) -> PendingRequest:
        """The live, undecided request bound to this browser; reading binds nothing (C8)."""
        with self._lock:
            return self._checked(request_id, binding)[1]

    def take(self, request_id, binding, expected: PendingRequest) -> PendingRequest:
        """Consume the request under the lock: exactly one decision wins (409 for the second)."""
        with self._lock:
            key, request = self._checked(request_id, binding)
            if request != expected:
                raise RequestRefused("OAUTH_REQUEST_DECIDED")
            self._requests[key] = replace(request, decided=True)
            return request

    def decide(self, request_id, binding, expected: PendingRequest, code: PendingCode | None) -> str | None:
        """Consume the request and, for an approval (`code`), issue its code under one lock.

        Exactly one decision wins (409 for the second). A full code store raises StoreFull
        and leaves the request undecided, so the person can try again. Returns the raw code,
        or None for a denial.
        """
        raw = secrets.token_urlsafe(32) if code is not None else None
        with self._lock:
            now = self._clock()
            self._purge(now)
            key, request = self._checked(request_id, binding)
            if request != expected:
                raise RequestRefused("OAUTH_REQUEST_DECIDED")
            if code is not None:
                if len(self._codes) >= MAX_CODES:
                    raise StoreFull()
                code.expires_at = now + CODE_TTL
                code.retain_until = now + USED_CODE_RETENTION
                self._codes[digest(raw)] = code
            self._requests[key] = replace(request, decided=True)
        return raw

    def add_code(self, code: PendingCode) -> str:
        raw = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._purge(now)
            if len(self._codes) >= MAX_CODES:
                raise StoreFull()
            code.expires_at = now + CODE_TTL
            code.retain_until = now + USED_CODE_RETENTION
            self._codes[digest(raw)] = code
        return raw

    def redeem(self, raw) -> tuple[PendingCode | None, bool]:
        """(code, first) for a known code; first is False for a second redemption (RFC 6749 §10.5).

        A missing or expired unused code is (None, False).
        """
        if not isinstance(raw, str) or not raw or len(raw) > 128:
            return None, False
        with self._lock:
            code = self._codes.get(digest(raw))
            if code is None:
                return None, False
            if code.used:
                code.reused = True
                return code, False
            if code.expires_at <= self._clock():
                return None, False
            code.used = True
            return code, True

    def attach_grant(self, code: PendingCode, grant_id: int) -> bool:
        """Record the grant the first redemption created; True when a reuse was seen meanwhile."""
        with self._lock:
            code.grant_id = grant_id
            return code.reused

    def pending_count(self) -> int:
        with self._lock:
            return len(self._requests)

    def reset(self) -> None:
        with self._lock:
            self._requests.clear()
            self._codes.clear()


store = Store()
