import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, get_ident
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select

from another_s3_manager import access, database
from another_s3_manager.access import passwords, service, users
from another_s3_manager.models import Ban


@contextmanager
def capture_reader_writes():
    engine = database.get_engine()
    reader = get_ident()
    writes = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        if get_ident() == reader and statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")):
            writes.append(statement)

    event.listen(engine, "before_cursor_execute", capture)
    try:
        yield writes
    finally:
        event.remove(engine, "before_cursor_execute", capture)


def stored_bans():
    with database.session_scope() as session:
        return session.scalars(select(Ban.user_id)).all()


def ban(username):
    now = time.time()
    return access.ban_user(username, now + 3600, now, "test")


@pytest.mark.parametrize("state", ["empty", "active", "expired"])
def test_load_bans_issues_no_dml(state):
    if state != "empty":
        users.create_user("alice", "hash")
        users.save_bans({"alice": {"banned_until": time.time() + (3600 if state == "active" else -3600)}})
    with capture_reader_writes() as writes:
        assert set(users.load_bans()) == ({"alice"} if state == "active" else set())
    assert writes == []
    assert len(stored_bans()) == (0 if state == "empty" else 1)


@pytest.mark.parametrize("writer", ["ban", "unban"])
def test_only_writers_remove_expired_bans_and_preserve_other_active_rows(writer, mocker):
    alice = users.create_user("alice", "hash")
    users.create_user("bob", "hash")
    users.create_user("expired", "hash")
    now = time.time()
    lock = mocker.spy(users, "begin_write")
    users.save_bans({"alice": {"banned_until": now + 3600}, "expired": {"banned_until": now - 1}})
    lock.assert_called_once()
    original = users.load_bans()["alice"]
    assert len(stored_bans()) == 2
    lock.reset_mock()
    if writer == "ban":
        assert ban("bob") == "banned"
        lock.assert_called_once()
        assert len(stored_bans()) == 2
        assert access.ban_user("bob", now + 7200, now, "renewed") == "banned"
        assert users.load_bans()["bob"]["reason"] == "renewed"
        assert access.unban_user("bob") is True
    else:
        assert access.unban_user("expired") is False
        lock.assert_called_once()
    assert access.unban_user("bob") is False
    assert stored_bans() == [alice["id"]]
    assert users.load_bans() == {"alice": original}


def test_login_uses_one_ban_snapshot_across_expiry(monkeypatch):
    users.create_user("alice", "hash")
    users.create_user("bob", "hash")
    now = 2_000_000_000
    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(users, "time", clock)
    monkeypatch.setattr(service, "time", clock)
    users.save_bans({"alice": {"banned_until": now + 1}})
    load = users.load_bans

    def load_then_advance():
        nonlocal now
        snapshot = load()
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(access.ban_user, "bob", now + 3600, now, "new").result(timeout=10) == "banned"
        now += 2
        return snapshot

    monkeypatch.setattr(users, "load_bans", load_then_advance)
    with capture_reader_writes() as writes, pytest.raises(access.AuthenticationError) as error:
        access.authenticate_local("alice", "wrong", {})
    assert writes == []
    assert error.value.code == "banned"
    assert set(load()) == {"bob"}


@pytest.mark.parametrize("change,expected", [("promote", "admin"), ("delete", "missing"), ("replace", "banned")])
def test_ban_decision_uses_current_owner_after_caller_lookup(monkeypatch, change, expected):
    users.create_user("alice", "hash")
    # Keep the original id from being reused on SQLite.
    users.create_user("other", "hash")
    lookup = users.get_user_by_username
    original_ban = users.ban_user
    outcomes = []

    def change_after_lookup(username):
        snapshot = lookup(username)
        if change == "promote":
            users.update_user(username, is_admin=True)
        else:
            users.delete_user(username)
            if change == "replace":
                users.create_user(username, "replacement")
        return snapshot

    def observe(*args, **kwargs):
        result = original_ban(*args, **kwargs)
        outcomes.append(result)
        return result

    monkeypatch.setattr(users, "get_user_by_username", change_after_lookup)
    monkeypatch.setattr(users, "ban_user", observe)
    for _ in range(3):
        access.record_login_attempt("alice", False)
    assert outcomes == [expected]
    assert stored_bans() == ([lookup("alice")["id"]] if change == "replace" else [])


def test_twenty_concurrent_failed_logins_count_every_attempt(monkeypatch):
    alice = users.create_user("alice", "stored", must_change_password=False)
    verified = Barrier(20)

    def verify(plain, hashed):
        # All callers must pass the ban check before any failed attempt is recorded.
        verified.wait(timeout=15)
        return plain == hashed

    def login(_):
        with pytest.raises(access.AuthenticationError) as error:
            access.authenticate_local("alice", "wrong", {})
        assert error.value.code == "invalid_password"

    monkeypatch.setattr(passwords, "verify_password", verify)
    with ThreadPoolExecutor(max_workers=20) as pool:
        list(pool.map(login, range(20), timeout=30))
    assert service._login_attempts["alice"]["failed_count"] == 20
    assert stored_bans() == [alice["id"]]


@pytest.mark.parametrize("same_user", [False, True])
@pytest.mark.parametrize("ban_first", [False, True])
def test_concurrent_ban_and_unban_are_serialized(same_user, ban_first):
    users.create_user("alice", "hash")
    users.create_user("bob", "hash")
    if not same_user:
        assert ban("alice") == "banned"
    start = Barrier(2)

    target = "alice" if same_user else "bob"

    def competing_writer():
        start.wait(timeout=10)
        return access.unban_user("alice") if ban_first else ban(target)

    with ThreadPoolExecutor(max_workers=1) as pool:
        # The reentrant lock lets the current thread win in either order.
        with access.role_grants_lock:
            other = pool.submit(competing_writer)
            start.wait(timeout=10)
            if ban_first:
                assert ban(target) == "banned"
            else:
                assert access.unban_user("alice") is (not same_user)
        if ban_first:
            assert other.result(timeout=10) is True
        else:
            assert other.result(timeout=10) == "banned"
    if same_user:
        assert set(users.load_bans()) == (set() if ban_first else {"alice"})
    else:
        assert set(users.load_bans()) == {"bob"}
