"""The personal-token policy (mcp_oauth.personal_tokens, 1.8.0): one rule, on use and on create."""

import pytest
from tests.settings_store import save_config

from another_s3_manager import access, api_tokens, config, users


@pytest.mark.parametrize(
    "stored,expected",
    [
        ({}, "all"),
        ({"mcp_oauth": {}}, "all"),
        *(({"mcp_oauth": {"personal_tokens": p}}, p) for p in ("all", "admins", "off")),
    ],
)
def test_policy_values(stored, expected):
    assert access.personal_tokens_policy(stored) == expected


@pytest.mark.parametrize(
    "stored,message",
    [
        ({"mcp_oauth": []}, "mcp_oauth must be an object"),
        ({"mcp_oauth": "off"}, "mcp_oauth must be an object"),
        ({"mcp_oauth": {"personal_tokens": "none"}}, "mcp_oauth.personal_tokens must be all, admins or off"),
        ({"mcp_oauth": {"personal_tokens": None}}, "mcp_oauth.personal_tokens must be all, admins or off"),
        ({"mcp_oauth": {"personal_tokens": True}}, "mcp_oauth.personal_tokens must be all, admins or off"),
    ],
)
def test_policy_refuses_malformed_values(stored, message):
    with pytest.raises(ValueError, match=message):
        access.personal_tokens_policy(stored)


@pytest.mark.parametrize(
    "policy,admin,allowed",
    [
        ("all", False, True),
        ("all", True, True),
        ("admins", False, False),
        ("admins", True, True),
        ("off", False, False),
        ("off", True, False),
    ],
)
def test_pat_allowed(policy, admin, allowed):
    assert access.pat_allowed({"is_admin": admin}, policy) is allowed


def _set_policy(policy):
    current = config.load_config(force_reload=True)
    save_config({**current, "mcp_oauth": {"personal_tokens": policy}})


@pytest.mark.parametrize("policy", ["all", "admins", "off"])
@pytest.mark.parametrize("admin", [False, True], ids=["member", "admin"])
def test_policy_on_use_keeps_tokens(policy, admin):
    user = users.create_user("holder", "hash", is_admin=admin, allowed_roles=[], must_change_password=False)
    token, plaintext = api_tokens.create_token(user["id"], "agent", True, 100)
    stored = {"roles": [], "mcp_oauth": {"personal_tokens": policy}}
    if access.pat_allowed({"is_admin": admin}, policy):
        assert access.authenticate_bearer("Bearer " + plaintext, lambda: stored).token.id == token.id
    else:
        with pytest.raises(access.AuthenticationError) as error:
            access.authenticate_bearer("Bearer " + plaintext, lambda: stored)
        assert (error.value.code, error.value.message) == (access.PAT_NOT_ALLOWED, access.PAT_NOT_ALLOWED_MESSAGE)
    # Never revoked by the policy: switching back restores the token.
    assert [t.id for t in api_tokens.list_tokens_for_user(user["id"])] == [token.id]
    assert access.authenticate_bearer("Bearer " + plaintext, lambda: {"roles": []}).token.id == token.id


@pytest.mark.parametrize("policy", ["all", "admins", "off"])
def test_policy_on_create(policy):
    member = users.create_user("member", "hash", is_admin=False, allowed_roles=[], must_change_password=False)
    admin = users.create_user("boss", "hash", is_admin=True, allowed_roles=[], must_change_password=False)
    _set_policy(policy)

    def issue(actor, name, **kwargs):
        try:
            access.create_account_token(actor, name=name, is_read_only=True, max_read_bytes=100, **kwargs)
        except access.TokenError as error:
            assert error.code == "pat_not_allowed"
            return False
        return True

    assert issue(member, "own") is access.pat_allowed(member, policy)
    assert issue(admin, "own") is access.pat_allowed(admin, policy)
    # Admin issuance on behalf of a user follows the owner, not the issuing admin.
    assert issue(admin, "for-member", target_user_id=member["id"], owner_username="member") is (policy == "all")


def test_config_file_with_a_bad_policy_is_invalid(tmp_path):
    from another_s3_manager.constants import CONFIG_FILE

    CONFIG_FILE.write_text('{"roles": [], "mcp_oauth": {"personal_tokens": "nobody"}}', encoding="utf-8")
    with pytest.raises(config.ConfigInvalid, match="mcp_oauth.personal_tokens must be all, admins or off"):
        config.load_config(force_reload=True)
