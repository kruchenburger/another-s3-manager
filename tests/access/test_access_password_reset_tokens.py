"""A password reset ends the account's personal MCP tokens; a change of one's own password does not."""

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


@pytest.mark.parametrize("reset", list(RESETS))
def test_a_reset_that_cannot_revoke_the_tokens_changes_nothing(reset, monkeypatch):
    from another_s3_manager.access import tokens

    actor = account("operator", is_admin=True)
    target = account("admin", is_admin=True)
    give_tokens(target)
    before = users.get_user_by_id(target["id"])

    def fail(*_args):
        raise RuntimeError("revocation failed")

    monkeypatch.setattr(tokens, "revoke_active_tokens", fail)
    with pytest.raises(RuntimeError, match="revocation failed"):
        RESETS[reset](actor, target)

    after = users.get_user_by_id(target["id"])
    assert (after["password_hash"], after["session_epoch"]) == (before["password_hash"], before["session_epoch"])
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
