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
