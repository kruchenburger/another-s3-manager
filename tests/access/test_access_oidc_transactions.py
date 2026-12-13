import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import func, select
from tests.test_oidc_login_integration import begin

from another_s3_manager import access
from another_s3_manager.access.oidc.transactions import safe_return_to, transaction_key
from another_s3_manager.database import reset_engine_for_tests, session_scope
from another_s3_manager.models import OidcLoginTransaction


@given(st.text(max_size=2200))
@pytest.mark.sqlite_only
def test_safe_return_property(value):
    result = safe_return_to(value)
    assert result == "/" or (
        result.startswith("/")
        and not result.startswith(("//", "/\\"))
        and len(result.encode()) <= 2048
        and all(ord(c) >= 32 and ord(c) != 127 for c in result)
    )


@pytest.mark.sqlite_only
def test_derived_key_cannot_issue_session():
    from jose import jwt

    token = jwt.encode({"typ": "oidc_tx", "exp": 9999999999}, transaction_key(), algorithm="HS256")
    assert access.decode_session_payload(token) is None


@pytest.mark.sqlite_only
def test_entropy_pkce_and_three_independent_cookie_limit(oidc, monkeypatch):
    import base64
    import hashlib
    from urllib.parse import parse_qs, urlsplit

    from another_s3_manager.access.oidc.transactions import decode_transaction

    cookies, seen = {}, set()
    first_name = None
    for index in range(4):
        result = access.start_oidc_login("/files?q=1", cookies)
        params = {key: values[0] for key, values in parse_qs(urlsplit(result.redirect).query).items()}
        for operation in result.cookies:
            if operation.max_age:
                cookies[operation.name] = operation.value
                first_name = first_name or operation.name
            else:
                cookies.pop(operation.name, None)
        tx = decode_transaction(next(op.value for op in result.cookies if op.max_age))
        assert len(tx["state"]) == 43 and len(tx["nonce"]) == 43 and len(tx["cv"]) == 86
        assert tx["state"] not in seen
        seen.add(tx["state"])
        assert (
            params["code_challenge"]
            == base64.urlsafe_b64encode(hashlib.sha256(tx["cv"].encode()).digest()).rstrip(b"=").decode()
        )
        assert params["code_challenge_method"] == "S256"
        assert tx["rt"] == "/files?q=1"
        assert tx["exp"] - tx["iat"] == 600
        assert len(cookies) == min(index + 1, 3)
    assert first_name not in cookies


def test_atomic_consume_has_one_winner():
    now = datetime.now(UTC)
    start = Barrier(2)

    def consume():
        start.wait(timeout=10)
        return access.consume_login_transaction("state", now + timedelta(minutes=5), now=now)

    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = pool.submit(consume), pool.submit(consume)
        assert sorted([a.result(timeout=10), b.result(timeout=10)]) == [False, True]


def test_consumed_transaction_survives_restart():
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=5)
    assert access.consume_login_transaction("state", expires, now=now)
    reset_engine_for_tests()
    assert not access.consume_login_transaction("state", expires, now=now)


def test_expired_transaction_cannot_consume():
    now = datetime.now(UTC)
    assert not access.consume_login_transaction("state", now, now=now)
    assert not access.consume_login_transaction("state", now - timedelta(seconds=1), now=now)


def test_expiry_is_checked_again_after_acquiring_writer_lock(monkeypatch):
    from another_s3_manager.access import users
    from another_s3_manager.access.oidc import transactions

    current = datetime(2030, 1, 1, tzinfo=UTC)
    deadline = current + timedelta(seconds=1)
    begin = users.begin_write

    class Clock:
        @staticmethod
        def now(tz):
            return current.astimezone(tz)

    def acquire_at_deadline(session):
        nonlocal current
        begin(session)
        current = deadline

    monkeypatch.setattr(transactions, "datetime", Clock)
    monkeypatch.setattr(users, "begin_write", acquire_at_deadline)
    assert not access.consume_login_transaction("waiting", deadline)
    assert current == deadline
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(OidcLoginTransaction)) == 0


def test_row_left_unconsumed_by_an_older_start_is_consumed_once():
    import hashlib

    now = datetime.now(UTC)
    expires = now + timedelta(minutes=5)
    with session_scope() as session:
        session.add(OidcLoginTransaction(state_hash=hashlib.sha256(b"old").hexdigest(), expires_at=expires))
    assert access.consume_login_transaction("old", expires, now=now)
    assert not access.consume_login_transaction("old", expires, now=now)


def test_purge_is_bounded_and_preserves_live_transactions():
    now = datetime.now(UTC)
    with session_scope() as session:
        session.add_all(
            [OidcLoginTransaction(state_hash=f"{i:064x}", expires_at=now - timedelta(seconds=1)) for i in range(250)]
        )
    assert access.consume_login_transaction("live", now + timedelta(minutes=5), now=now)
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(OidcLoginTransaction)) == 151
    assert access.consume_login_transaction("other", now + timedelta(minutes=5), now=now)
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(OidcLoginTransaction)) == 52


def test_ledger_consume_precedes_exchange_and_survives_restart(oidc):
    from concurrent.futures import ThreadPoolExecutor

    from another_s3_manager.database import reset_engine_for_tests

    query, cookies = begin(oidc)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: asyncio.run(access.complete_oidc_login(query, cookies)), range(2)))
    assert sum(bool(result.session) for result in results) == 1
    assert oidc.calls == 1
    reset_engine_for_tests()
    assert asyncio.run(access.complete_oidc_login(query, cookies)).session is None
    assert oidc.calls == 1


def test_anonymous_starts_write_nothing_and_never_lock_sso_out(oidc):
    """C-03: starts are stateless, so no number of them can refuse the next one."""

    def count():
        with session_scope() as session:
            return session.scalar(select(func.count()).select_from(OidcLoginTransaction))

    before = count()
    for _ in range(200):
        assert access.start_oidc_login("/", {}).code is None
    assert count() == before
    # A real user's start and callback still work after the flood, exactly once.
    query, cookies = begin(oidc)
    assert asyncio.run(access.complete_oidc_login(query, cookies)).session
    assert count() == before + 1
    assert asyncio.run(access.complete_oidc_login(query, cookies)).session is None
