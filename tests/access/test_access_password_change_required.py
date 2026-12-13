"""C-07: an account whose password an admin set may only change it (Access rule)."""

import pytest

from another_s3_manager import access


def test_rule_refuses_only_pending_accounts():
    with pytest.raises(access.AuthenticationError) as error:
        access.require_password_current({"must_change_password": True})
    assert error.value.code == access.PASSWORD_CHANGE_REQUIRED
    access.require_password_current({"must_change_password": False})
    access.require_password_current({"must_change_password": True, "auth_source": "oidc"})
    access.require_password_current({})


def test_bearer_tokens_of_a_pending_account_wait_for_the_change():
    from another_s3_manager import api_tokens, users

    user = users.create_user("pending", access.hash_password("Temp-pass-1A"))
    assert user["must_change_password"] is True
    _, plaintext = api_tokens.create_token(user["id"], "agent", False, 1024)
    with pytest.raises(access.AuthenticationError) as error:
        access.authenticate_bearer("Bearer " + plaintext, dict)
    assert error.value.code == access.PASSWORD_CHANGE_REQUIRED
    # Changing the password unlocks the same, unrevoked token.
    access.change_own_password(access.principal_for(user["id"]).to_user_dict(), "Temp-pass-1A", "Fresh-pass-2B")
    assert access.authenticate_bearer("Bearer " + plaintext, dict).principal.username == "pending"
