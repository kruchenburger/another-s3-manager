"""Stateless OIDC login transactions with a durable, hash-only, single-use ledger.

A start writes nothing on the server: state, nonce, PKCE verifier, return path and
expiry travel in the signed transaction cookie. The ledger records a state hash only
when a callback consumes it, so each state is accepted once (across restarts) and an
anonymous client hammering the start endpoint cannot fill a shared table and lock
everyone out of SSO (C-03). Rows expire with their transaction and are purged in
bounded batches.
"""

import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jose import JWTError, jwt
from sqlalchemy import delete, select, update

from another_s3_manager.access.sessions import get_jwt_secret_key
from another_s3_manager.access.users import write_scope
from another_s3_manager.models import OidcLoginTransaction

logger = logging.getLogger(__name__)
TX_COOKIE_PREFIX = "oidc_tx_"


def transaction_cookie_name(state, *, max_length: int | None = 128) -> str | None:
    """The transaction cookie for a callback state; None when the state is unacceptable.

    max_length=None skips the size limit, for cleanup after a failed callback.
    """
    if (
        not isinstance(state, str)
        or not state
        or (max_length is not None and len(state) > max_length)
        or not all(c.isascii() and (c.isalnum() or c in "-_") for c in state)
    ):
        return None
    return TX_COOKIE_PREFIX + state[:8]


@dataclass(frozen=True)
class CookieOperation:
    name: str
    value: str = field(default="", repr=False)
    max_age: int = 0


@dataclass(frozen=True)
class OidcStart:
    redirect: str = field(repr=False)
    cookies: tuple[CookieOperation, ...] = ()
    code: str | None = None


@dataclass(frozen=True)
class OidcCompletion:
    redirect: str
    cookies: tuple[CookieOperation, ...] = ()
    code: str | None = None
    session: str | None = field(default=None, repr=False)
    lifetime_minutes: int = 0


def safe_return_to(value):
    if (
        not isinstance(value, str)
        or len(value.encode("utf-8")) > 2048
        or not value.startswith("/")
        or value.startswith(("//", "/\\"))
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        return "/"
    return value


def transaction_key():
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"asm-oidc-tx-v1").derive(
        get_jwt_secret_key().encode()
    )


def decode_transaction(token):
    try:
        payload = jwt.decode(token, transaction_key(), algorithms=["HS256"])
        if payload.get("typ") != "oidc_tx" or payload.get("intent") != "login" or type(payload.get("exp")) is not int:
            return None
        if any(not isinstance(payload.get(key), str) or not payload[key] for key in ("state", "nonce", "cv", "rt")):
            return None
        return payload
    except (JWTError, ValueError, TypeError):
        return None


def new_transaction(return_to, cookies, settings, metadata):
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    now = int(time.time())
    payload = {
        "typ": "oidc_tx",
        "intent": "login",
        "state": state,
        "nonce": nonce,
        "cv": verifier,
        "rt": safe_return_to(return_to),
        "iat": now,
        "exp": now + 600,
    }
    existing = []
    operations = []
    for name, value in cookies.items():
        if name.startswith(TX_COOKIE_PREFIX):
            tx = decode_transaction(value)
            if tx:
                existing.append((tx.get("iat", 0), name))
            else:
                operations.append(CookieOperation(name))
    for _, name in sorted(existing, key=lambda item: item[0])[: max(0, len(existing) - 2)]:
        operations.append(CookieOperation(name))
    operations.append(
        CookieOperation(transaction_cookie_name(state), jwt.encode(payload, transaction_key(), algorithm="HS256"), 600)
    )
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": settings.client_id,
            "redirect_uri": settings.redirect_uri,
            "scope": " ".join(settings.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    endpoint = metadata["authorization_endpoint"]
    return OidcStart(endpoint + ("&" if "?" in endpoint else "?") + query, tuple(operations))


def consume_transaction(query, cookies):
    state = query.get("state", "")
    name = transaction_cookie_name(state)
    if name is None:
        return None, ()
    operations = (CookieOperation(name),)
    tx = decode_transaction(cookies.get(name, ""))
    if (
        tx is None
        or not secrets.compare_digest(state, tx["state"])
        or not consume_login_transaction(state, datetime.fromtimestamp(tx["exp"], UTC))
    ):
        return None, operations
    return tx, operations


def _purge(session, now):
    expired = session.scalars(
        select(OidcLoginTransaction.state_hash)
        .where(OidcLoginTransaction.expires_at <= now)
        .order_by(OidcLoginTransaction.expires_at)
        .limit(100)
    ).all()
    if expired:
        session.execute(
            delete(OidcLoginTransaction).where(OidcLoginTransaction.state_hash.in_(expired)),
            execution_options={"synchronize_session": False},
        )


def consume_login_transaction(state: str, expires_at: datetime, *, now=None) -> bool:
    """Record the state as consumed; True exactly once per state, False for a replay or an expired one.

    `expires_at` is the transaction's own expiry (from the signed cookie): the row lives
    until then, so a replay inside the cookie's lifetime is refused, and a restart keeps
    the record. A row left unconsumed by a start before this release is consumed too.
    """
    if expires_at <= (now or datetime.now(UTC)):
        return False
    state_hash = hashlib.sha256(state.encode()).hexdigest()
    with write_scope() as session:
        # A cookie can expire while waiting for the writer lock.
        now = now or datetime.now(UTC)
        if expires_at <= now:
            return False
        _purge(session, now)
        updated = session.execute(
            update(OidcLoginTransaction)
            .where(
                OidcLoginTransaction.state_hash == state_hash,
                OidcLoginTransaction.consumed_at.is_(None),
                OidcLoginTransaction.expires_at > now,
            )
            .values(consumed_at=now)
        )
        if updated.rowcount == 1:
            return True
        if session.get(OidcLoginTransaction, state_hash) is not None:
            return False
        session.add(OidcLoginTransaction(state_hash=state_hash, expires_at=expires_at, consumed_at=now))
        return True
