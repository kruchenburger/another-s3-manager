"""M1 end to end through commit_login: initial and sync semantics of an admit-only result."""

import pytest
from tests.access import sso_link_helpers as h

from another_s3_manager import access, config
from another_s3_manager.access import users
from another_s3_manager.access.oidc import identities

ADMIT = [{"claim": "groups", "value": "staff", "admit": True}]


def login(groups):
    cfg = config.load_config(force_reload=True)
    claims = {"iss": h.ISSUER, "sub": "kc-staff", "preferred_username": "staff", "groups": groups}
    return identities.commit_login(claims, cfg, access.oidc_settings(cfg), None)


@pytest.mark.parametrize("mode", ["initial", "sync"])
def test_admit_only_user_signs_in_without_roles_and_is_refused_when_rule_stops(monkeypatch, mode):
    h.configure(monkeypatch, mode=mode)
    h.set_config(mode=mode, rules=ADMIT)
    h.admin()
    token, refusal, result = login(["staff"])
    assert refusal is None and result.admitted
    user = access.authenticate_session(token).user
    assert user["allowed_roles"] == [] and user["is_admin"] is False
    assert login(["other"])[1] == "no_access"


def test_sync_admit_only_clears_roles_and_initial_keeps_them(monkeypatch):
    h.configure(monkeypatch, mode="initial")
    h.set_config(mode="initial", rules=ADMIT)
    h.admin()
    token, _, _ = login(["staff"])
    user_id = access.authenticate_session(token).id
    users.update_user("staff", allowed_roles=["Default"], is_admin=True)
    login(["staff"])
    assert users.get_user_by_id(user_id)["allowed_roles"] == ["Default"]
    h.set_config(mode="sync", rules=ADMIT)
    login(["staff"])
    after = users.get_user_by_id(user_id)
    assert after["allowed_roles"] == [] and after["is_admin"] is False
