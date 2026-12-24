"""A password reset ends the account's personal MCP tokens; a change of one's own password does not."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from threading import Event

import pytest
from sqlalchemy import select

from another_s3_manager import access, api_tokens, users
from another_s3_manager.database import session_scope
from another_s3_manager.models import ApiToken


def account(username, **fields):
    return users.create_user(username, access.hash_password("Old-password-1"), must_change_password=False, **fields)


def give_tokens(*accounts):
    for owner in accounts:
        for name in ("laptop", "ci"):
            api_tokens.create_token(owner["id"], name, True, 1024)


def active_tokens(owner):
    with session_scope() as session:
        query = select(ApiToken.id).where(ApiToken.user_id == owner["id"], ApiToken.revoked_at.is_(None))
        return len(session.scalars(query).all())


def admin_reset(actor, username):
    access.update_account(actor, username, {"password_hash": access.hash_password("New-password-1")})


RESETS = {
    "admin": lambda actor, target: admin_reset(actor, target["username"]),
    "console": lambda actor, target: access.reset_admin_password(access.hash_password("New-password-1")),
    "console-local": lambda actor, target: access.recover_local_account(target["username"], password="New-password-1"),
}


@pytest.mark.parametrize("reset", list(RESETS))
def test_a_password_reset_revokes_every_personal_token_of_the_account(reset):
    actor = account("operator", is_admin=True)
    target = account("admin", is_admin=True)
    give_tokens(actor, target)

    RESETS[reset](actor, target)

    assert (active_tokens(target), active_tokens(actor)) == (0, 2)


def test_an_admin_resetting_their_own_password_through_the_admin_route_loses_the_tokens():
    actor = account("operator", is_admin=True)
    give_tokens(actor)

    admin_reset(actor, "operator")

    assert active_tokens(actor) == 0


def test_changing_the_own_password_keeps_the_tokens():
    owner = account("alice")
    give_tokens(owner)

    access.change_own_password(owner, "Old-password-1", "New-password-1")

    assert active_tokens(owner) == 2


def test_other_account_changes_keep_the_tokens():
    actor = account("operator", is_admin=True)
    target = account("alice")
    give_tokens(target)

    access.update_account(actor, "alice", {"is_admin": True})
    access.update_account(actor, "alice", {"is_disabled": True})
    access.recover_local_account("alice", enable=True)

    assert active_tokens(target) == 2


# --- ADMIN_PASSWORD applied at start: a reset by the operator, but only when the password changes ---


def admin_from_environment(monkeypatch, env_password, *, force, provenance="env"):
    """The built-in admin with tokens, still on the old password, and another account with tokens."""
    admin = account("admin", is_admin=True, password_set_via=provenance)
    other = account("alice")
    give_tokens(admin, other)
    monkeypatch.setenv("ADMIN_PASSWORD", env_password)
    if force:
        monkeypatch.setenv("ADMIN_PASSWORD_FORCE", "1")
    else:
        monkeypatch.delenv("ADMIN_PASSWORD_FORCE", raising=False)
    return admin, other


@pytest.mark.parametrize("force,provenance", [(False, "env"), (True, "ui")], ids=["rotated", "forced"])
def test_a_new_password_from_the_environment_revokes_the_admin_tokens_once(force, provenance, monkeypatch):
    admin, other = admin_from_environment(monkeypatch, "New-password-1", force=force, provenance=provenance)

    assert users.sync_admin_password_from_env() is True

    assert (active_tokens(admin), active_tokens(other)) == (0, 2)
    # The next start, or another replica of this one, finds the password applied.
    api_tokens.create_token(admin["id"], "after", True, 1024)
    assert users.sync_admin_password_from_env() is False
    assert active_tokens(admin) == 1


@pytest.mark.parametrize("force", [False, True], ids=["unchanged", "forced"])
def test_a_start_with_the_stored_password_keeps_the_admin_tokens(force, monkeypatch):
    admin, _ = admin_from_environment(monkeypatch, "Old-password-1", force=force)

    assert users.sync_admin_password_from_env() is False

    assert active_tokens(admin) == 2


def environment_reset(force):
    def reset(actor, target):
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("ADMIN_PASSWORD", "New-password-1")
            if force:
                patch.setenv("ADMIN_PASSWORD_FORCE", "1")
            users.sync_admin_password_from_env()

    return reset


def token_rows(owner):
    with session_scope() as session:
        query = select(ApiToken.id, ApiToken.revoked_at).where(ApiToken.user_id == owner["id"]).order_by(ApiToken.id)
        return [tuple(row) for row in session.execute(query)]


ALL_RESETS = {**RESETS, "environment": environment_reset(False), "environment-forced": environment_reset(True)}


@pytest.mark.parametrize("reset", list(ALL_RESETS))
def test_a_reset_that_fails_after_revoking_changes_nothing(reset, monkeypatch):
    from another_s3_manager.access import tokens

    monkeypatch.delenv("ADMIN_PASSWORD_FORCE", raising=False)
    actor = account("operator", is_admin=True)
    target = account("admin", is_admin=True, password_set_via="env")
    give_tokens(target)
    before = users.get_user_by_id(target["id"]), token_rows(target)
    revoke = tokens.revoke_active_tokens

    def revoke_then_fail(session, *args):
        assert revoke(session, *args) == 2
        session.flush()
        raise RuntimeError("after the revocation")

    monkeypatch.setattr(tokens, "revoke_active_tokens", revoke_then_fail)
    with pytest.raises(RuntimeError, match="after the revocation"):
        ALL_RESETS[reset](actor, target)

    after = users.get_user_by_id(target["id"]), token_rows(target)
    for key in ("password_hash", "session_epoch", "password_set_via"):
        assert after[0][key] == before[0][key], key
    assert after[1] == before[1]


@pytest.mark.parametrize("first", ["issuance", "reset"])
def test_a_reset_and_a_token_issued_at_the_same_time(first, monkeypatch):
    """Both commit orders, serialized by the database alone, as between two replicas."""
    # `users` here is the compatibility module: write_scope reads the globals of access.users.
    from another_s3_manager.access import tokens
    from another_s3_manager.access import users as access_users

    actor = account("operator", is_admin=True)
    owner = account("alice")
    monkeypatch.setattr(access_users, "role_grants_lock", nullcontext())
    inside, reached, release = Event(), Event(), Event()
    begin_write = access_users.begin_write

    def watched_begin_write(session):
        if inside.is_set():  # the leader is past its own call: this is the follower
            reached.set()
        begin_write(session)

    monkeypatch.setattr(access_users, "begin_write", watched_begin_write)

    def pause():
        inside.set()
        assert release.wait(timeout=10)

    def issue():
        return access.create_account_token(owner, name="agent", is_read_only=True, max_read_bytes=100)

    def reset():
        admin_reset(actor, "alice")

    if first == "issuance":
        generate = tokens.generate_token

        def paused_generate():
            pause()  # inside the issuing transaction, after its check of the actor
            return generate()

        monkeypatch.setattr(tokens, "generate_token", paused_generate)
    else:
        revoke = tokens.revoke_active_tokens

        def paused_revoke(*args):
            count = revoke(*args)
            pause()  # the new password and the revocation are written, not committed
            return count

        monkeypatch.setattr(tokens, "revoke_active_tokens", paused_revoke)
    leader, follower = (issue, reset) if first == "issuance" else (reset, issue)

    with ThreadPoolExecutor(max_workers=2) as pool:
        leading = pool.submit(leader)
        assert inside.wait(timeout=10)
        following = pool.submit(follower)
        assert reached.wait(timeout=10)
        with pytest.raises(TimeoutError):
            following.result(timeout=0.5)  # waits for the writer lock
        release.set()
        leading.result(timeout=10)
        if first == "issuance":
            following.result(timeout=10)
        else:
            with pytest.raises(access.AuthenticationError) as error:
                following.result(timeout=10)
            assert error.value.code == "SESSION_EPOCH_MISMATCH"

    assert active_tokens(owner) == 0
