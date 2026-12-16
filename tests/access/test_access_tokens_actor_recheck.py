"""S1: PAT create, update and revoke recheck the actor inside the writer transaction (spec 11.3)."""

import pytest
from tests.access import sso_link_helpers as h

from another_s3_manager import access
from another_s3_manager.access import users
from another_s3_manager.database import session_scope
from another_s3_manager.models import User


def issue(actor, name="agent", **kwargs):
    return access.create_account_token(actor, name=name, is_read_only=True, max_read_bytes=100, **kwargs)


def denied(code, function, *args, **kwargs):
    with pytest.raises(access.AuthenticationError) as error:
        function(*args, **kwargs)
    assert error.value.code == code


def all_three(actor, token_id, *, as_admin=False):
    """Every PAT write a stale actor could still attempt."""
    kwargs = {"as_admin": True} if as_admin else {}
    yield lambda: issue(actor, "late")
    yield lambda: access.update_account_token(actor, token_id, name="renamed", **kwargs)
    yield lambda: access.revoke_account_token(actor, token_id, **kwargs)


def test_stale_request_after_link_cannot_manage_tokens(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    target = h.local("kits")
    token_id, _ = h.token(target["id"])
    jit = h.sso_account("kits-sso", "kc-kits")
    h.merge(actor, target, jit)
    for call in all_three(target, token_id):
        denied("SESSION_EPOCH_MISMATCH", call)
    assert h.active_tokens(target["id"]) == 1


def test_stale_request_after_unlink_cannot_manage_tokens(monkeypatch):
    h.configure(monkeypatch)
    actor = h.admin()
    jit = h.sso_account("jit", "kc-jit")
    token_id, _ = h.token(jit["id"])
    h.unlink(actor, jit, password_hash=access.hash_password("TempPassword1"))
    for call in all_three(jit, token_id):
        denied("SESSION_EPOCH_MISMATCH", call)


def test_disabled_actor_and_password_change_required_are_refused():
    owner = users.create_user("owner", "hash", must_change_password=False)
    token, _ = issue(owner)
    users.update_user("owner", is_disabled=True)
    for call in all_three(owner, token.id):
        with pytest.raises(access.AuthenticationError) as error:
            call()
        assert error.value.code in {"ACCOUNT_DISABLED", "SESSION_EPOCH_MISMATCH"}
    held = users.create_user("held", "hash", must_change_password=True)
    denied(access.PASSWORD_CHANGE_REQUIRED, issue, held)


def test_admin_variants_recheck_admin_rights_in_the_transaction():
    admin = users.create_user("root", "hash", is_admin=True, must_change_password=False)
    owner = users.create_user("owner", "hash", must_change_password=False)
    token, _ = issue(owner)
    with session_scope() as session:
        session.get(User, admin["id"]).is_admin = False  # demoted without an epoch bump
    calls = [
        lambda: issue(admin, "late", target_user_id=owner["id"]),
        lambda: access.update_account_token(admin, token.id, as_admin=True, name="renamed"),
        lambda: access.revoke_account_token(admin, token.id, as_admin=True),
    ]
    for call in calls:
        with pytest.raises(access.TokenError) as error:
            call()
        assert error.value.code == "admin_required"
    assert h.active_tokens(owner["id"]) == 1


def test_admin_issuance_for_a_replaced_user_is_refused():
    admin = users.create_user("root", "hash", is_admin=True, must_change_password=False)
    owner = users.create_user("owner", "hash", must_change_password=False)
    expected = access.account_identity(owner)
    users.delete_user("owner")
    replacement = users.create_user("owner", "hash", must_change_password=False)
    with session_scope() as session:
        # Simulate SQLite id reuse: the new account takes the old id.
        session.get(User, replacement["id"]).id = expected[0]
    with pytest.raises(access.TokenError) as error:
        issue(admin, target_user_id=expected[0], expected_owner=expected)
    assert error.value.code == "user_not_found"
    current = users.get_user_by_id(expected[0])
    token, _ = issue(admin, target_user_id=expected[0], expected_owner=access.account_identity(current))
    assert token.user_id == expected[0]
