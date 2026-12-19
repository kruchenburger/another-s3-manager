import pytest

from another_s3_manager import access


def test_unknown_grants_are_case_sensitive_and_reported_once_in_request_order():
    config = {"roles": [{"name": "Team"}, {}, {"name": None}]}
    with pytest.raises(access.AccessDenied) as refusal:
        access.validate_role_grants(["Z", "Team", "team", "Z", "A", "team"], config)
    assert refusal.value.code == "unknown_role_grants"
    assert str(refusal.value) == "Unknown role(s): Z, team, A. Create the role first or remove it from the list."


def test_validation_accepts_clear_and_preserves_known_grants():
    access.validate_role_grants([], {})
    roles = ["Team", "team", "Team"]
    access.validate_role_grants(roles, {"roles": [{"name": "team"}, {"name": "Team"}]})
    assert roles == ["Team", "team", "Team"]


def test_prune_locks_before_counting_grants(monkeypatch):
    from another_s3_manager.access import users

    users.create_user("member", "hash", allowed_roles=["Team"])
    begin = users.begin_write
    locked = []

    def begin_before_read(session):
        assert not session.in_transaction()
        begin(session)
        locked.append(session)

    monkeypatch.setattr(users, "begin_write", begin_before_read)
    with access.role_grants_lock:
        assert access.prune_role_grants({"Team"}) == {"Team": 1}
    assert len(locked) == 1
    assert users.count_grants_by_role() == {}


def _seed_member():
    from another_s3_manager.access import users

    users.create_user("member", "hash", allowed_roles=["Team", "Other"])
    users.update_user("member", default_role="Team")
    return users


def test_pruning_joins_the_callers_transaction():
    users = _seed_member()
    users.create_user("guest", "hash", allowed_roles=["Team"])
    with users.write_scope() as session:
        removed = access.prune_role_grants_in_transaction(session, {"Team", "Absent"})
        assert removed == {"Absent": 0, "Team": 2}
        assert access.prune_role_grants_in_transaction(session, set()) == {}
    assert users.count_grants_by_role() == {"Other": 1}
    member = users.get_user_by_username("member")
    assert member["allowed_roles"] == ["Other"] and member["default_role"] is None


def test_rollback_of_the_callers_transaction_restores_grants_and_defaults(monkeypatch):
    users = _seed_member()
    # The caller may still roll back, so nothing may report the grants as pruned.
    monkeypatch.setattr(users.logger, "info", lambda *args: pytest.fail("Pruning logged before the commit"))
    with pytest.raises(RuntimeError, match="publication failed"):
        with users.write_scope() as session:
            assert access.prune_role_grants_in_transaction(session, {"Team"}) == {"Team": 1}
            raise RuntimeError("publication failed")
    assert users.count_grants_by_role() == {"Other": 1, "Team": 1}
    member = users.get_user_by_username("member")
    assert member["allowed_roles"] == ["Other", "Team"] and member["default_role"] == "Team"
