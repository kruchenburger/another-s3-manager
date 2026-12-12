import pytest


def test_recovery_password_policy_reloads_configured_requirements(monkeypatch):
    from another_s3_manager import access, config

    def load(*, force_reload):
        assert force_reload is True
        return {"password_min_length": 0, "password_min_special": 2, "roles": []}

    monkeypatch.setattr(config, "load_config", load)
    policy, fallback = access.recovery_password_policy()
    assert fallback is False
    assert policy == {"password_min_length": 0, "password_min_special": 2}
    with pytest.raises(access.AccessDenied) as exc:
        access.require_recovery_password("Abcdefg1")
    assert exc.value.details["failed_requirements"] == ["password_min_special: need 2, got 0"]
    assert access.require_recovery_password("a!!") is False


@pytest.mark.parametrize("error", [ValueError, OSError])
def test_recovery_password_policy_falls_back_on_load_failure(monkeypatch, error):
    from another_s3_manager import access, config

    def load(*, force_reload):
        raise error("unreadable")

    monkeypatch.setattr(config, "load_config", load)
    policy, fallback = access.recovery_password_policy()
    assert fallback is True
    assert policy == {
        "password_min_length": 8,
        "password_min_uppercase": 1,
        "password_min_lowercase": 1,
        "password_min_digits": 1,
        "password_min_special": 0,
    }


def test_recovery_password_policy_ignores_cached_requirements_after_invalid_reload():
    from another_s3_manager import access, config

    config.CONFIG_FILE.write_text('{"password_min_length": 20}')
    assert config.load_config()["password_min_length"] == 20
    config.CONFIG_FILE.write_text("{broken")

    policy, fallback = access.recovery_password_policy()
    assert fallback is True
    assert policy["password_min_length"] == 8
    assert access.require_recovery_password("Abcdefg1") is True


def test_recovery_password_validation_errors_propagate(monkeypatch):
    from another_s3_manager import access, utils

    def broken_validator(password, policy):
        raise ValueError("validator failed")

    monkeypatch.setattr(utils, "validate_password", broken_validator)
    with pytest.raises(ValueError, match="validator failed"):
        access.require_recovery_password("Abcdefg1")


def test_local_recovery_validates_then_commits_atomically(monkeypatch):
    from another_s3_manager import access, users
    from another_s3_manager.database import session_scope
    from another_s3_manager.models import User

    user = users.create_user("sso", "!", is_admin=True, allowed_roles=["Default"])
    with session_scope() as session:
        row = session.get(User, user["id"])
        row.auth_source = "oidc"
        row.mapping_mode_applied = "initial"
        row.is_disabled = True
    before = users.get_user_by_id(user["id"])
    with pytest.raises(access.AccessDenied):
        access.recover_local_account("sso", password="!")
    assert users.get_user_by_id(user["id"]) == before
    access.recover_local_account("sso", password="RecoveredPassword1")
    after = users.get_user_by_id(user["id"])
    assert after["auth_source"] == "local" and after["is_disabled"] is True
    assert after["session_epoch"] == before["session_epoch"] + 1
    assert after["allowed_roles"] == ["Default"] and after["is_admin"] is True
    assert access.verify_password("RecoveredPassword1", after["password_hash"])
    access.recover_local_account("sso", enable=True)
    enabled = users.get_user_by_id(user["id"])
    assert enabled["is_disabled"] is False
    assert enabled["password_hash"] == after["password_hash"]
    assert enabled["session_epoch"] == after["session_epoch"]


def test_recovery_target_identity_and_replacement():
    from another_s3_manager import access, users
    from another_s3_manager.database import session_scope
    from another_s3_manager.models import User

    assert access.recovery_target_identity("missing") is None
    user = users.create_user("target", "!")
    identity = access.recovery_target_identity("target")
    assert identity == (user["id"], user["auth_generation"])
    with session_scope() as session:
        session.get(User, user["id"]).auth_generation = "replacement-generation"
    before = users.get_user_by_id(user["id"])
    with pytest.raises(access.AuthenticationError) as error:
        access.recover_local_account("target", enable=True, expected_identity=identity)
    assert error.value.code == "ACCOUNT_REPLACED"
    assert users.get_user_by_id(user["id"]) == before


def test_local_recovery_uses_the_fallback_policy_while_the_config_file_is_invalid():
    from another_s3_manager import access, config, users

    users.create_user("target", "hash", allowed_roles=["Default"])
    config.load_config()
    config.CONFIG_FILE.write_text("{broken")
    # Fallback: minimum 8, one upper/lower/digit — a short password is refused, a fitting one accepted.
    with pytest.raises(access.AccessDenied):
        access.recover_local_account("target", password="Short1")
    access.recover_local_account("target", password="Recovered1")
    assert access.verify_password("Recovered1", users.get_user_by_username("target")["password_hash"])
