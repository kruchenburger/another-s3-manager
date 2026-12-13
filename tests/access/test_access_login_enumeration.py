"""C-06: the sign-in door answers alike for existing and unknown usernames."""

import pytest

from another_s3_manager import access


def _four_wrong(username):
    answers = []
    for _ in range(4):
        with pytest.raises(access.AuthenticationError) as error:
            access.authenticate_local(username, "wrong", {})
        answers.append(error.value.message)
    return answers


def test_ban_answers_like_a_wrong_password():
    from another_s3_manager import users

    users.create_user("alice", access.hash_password("correct"))
    assert _four_wrong("alice") == _four_wrong("nobody") == ["Incorrect username or password"] * 4
    assert access.check_ban("alice") is True


def test_refusals_without_a_stored_hash_still_hash(monkeypatch):
    from another_s3_manager.access import passwords

    calls = []
    monkeypatch.setattr(passwords, "verify_password", lambda plain, hashed: calls.append(hashed) or False)
    with pytest.raises(access.AuthenticationError):
        access.authenticate_local("nobody", "wrong", {})
    assert len(calls) == 1


def test_login_attempt_tracking_is_bounded(monkeypatch):
    from another_s3_manager.access import service

    monkeypatch.setattr(service, "MAX_TRACKED_LOGIN_USERNAMES", 5)
    service._login_attempts.clear()
    for index in range(20):
        service.record_login_attempt(f"ghost-{index}", False)
    assert list(service._login_attempts) == [f"ghost-{index}" for index in range(15, 20)]
    service.record_login_attempt("ghost-15", True)
    assert list(service._login_attempts)[-1] == "ghost-15"
    assert service._login_attempts["ghost-15"]["failed_count"] == 0


def test_web_login_answers_alike_for_existing_and_missing_users(app_client):
    from another_s3_manager import users

    users.create_user("bob", access.hash_password("correct"))

    def four(username):
        return [
            (r.status_code, r.json())
            for r in (app_client.post("/api/login", data={"username": username, "password": "x"}) for _ in range(4))
        ]

    assert four("bob") == four("ghost") == [(401, {"detail": "Incorrect username or password"})] * 4
