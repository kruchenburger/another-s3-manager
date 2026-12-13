import pytest

from another_s3_manager import access


def test_empty_install_seed_wrong_password_and_admin_exemption():
    from another_s3_manager import users

    assert users.count_users() == 0
    for _ in range(4):
        with pytest.raises(access.AuthenticationError) as error:
            access.authenticate_local("admin", "wrong", {})
        assert error.value.code == "invalid_password"
    assert users.count_users() == 1
    assert users.load_bans() == {}
    user = access.authenticate_local("admin", "admin123", {}).to_user_dict()
    assert user["is_admin"] is True
    assert user["password_set_via"] == "env"


def test_local_ban_and_success_reset(monkeypatch):
    from another_s3_manager import users
    from another_s3_manager.access import service

    users.create_user("alice", access.hash_password("correct"))
    # Fix the clock so the exact remaining-minute message is deterministic.
    monkeypatch.setattr(service.time, "time", lambda: 2000000000)
    for _ in range(2):
        with pytest.raises(access.AuthenticationError):
            access.authenticate_local("alice", "wrong", {})
    access.authenticate_local("alice", "correct", {})
    assert service._login_attempts["alice"]["failed_count"] == 0
    for _ in range(3):
        with pytest.raises(access.AuthenticationError):
            access.authenticate_local("alice", "wrong", {})
    with pytest.raises(access.AuthenticationError) as error:
        access.authenticate_local("alice", "correct", {})
    # The ban answers like a wrong password (C-06); only the code tells adapters apart.
    assert (error.value.code, error.value.message) == ("banned", "Incorrect username or password")


@pytest.mark.parametrize("password", ["correct", "wrong"])
def test_disabled_login_is_wrong_password_without_verification(monkeypatch, password):
    from unittest.mock import Mock

    from another_s3_manager import users
    from another_s3_manager.access import passwords, service

    users.create_user("alice", access.hash_password("correct"))
    users.update_user("alice", is_disabled=True)
    stored_hash = users.get_user_by_username("alice")["password_hash"]
    verify = Mock(return_value=True)
    monkeypatch.setattr(passwords, "verify_password", verify)
    with pytest.raises(access.AuthenticationError) as error:
        access.authenticate_local("alice", password, {})
    assert (error.value.code, error.value.message) == ("invalid_password", "Incorrect username or password")
    assert service._login_attempts["alice"]["failed_count"] == 1
    # The account's own hash is never checked; only the dummy hash (equal timing, C-06) is.
    assert verify.call_count == 1
    assert verify.call_args.args[1] != stored_hash
