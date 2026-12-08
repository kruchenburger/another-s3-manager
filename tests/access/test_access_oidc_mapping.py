import pytest
from hypothesis import given
from hypothesis import strategies as st

from another_s3_manager.access.oidc.mapping import evaluate_mapping, groups_claim_allowed, rule_claim_allowed


def configured(claim="groups", value="/team/sub", roles=None, admin=False):
    return {
        "roles": [{"name": "read"}],
        "auth": {
            "oidc": {
                "role_mapping": {
                    "rules": [
                        {"claim": claim, "value": value, "roles": ["read"] if roles is None else roles, "admin": admin}
                    ]
                }
            }
        },
    }


@pytest.mark.parametrize(
    "value,allowed",
    [
        ("/team/sub", True),
        (["/team/sub"], True),
        ("sub", False),
        ("/TEAM/sub", False),
        (42, False),
        (["/team/sub", 1], False),
        ({"x": "/team/sub"}, False),
    ],
)
def test_keycloak_full_path_is_literal(value, allowed):
    assert evaluate_mapping({"groups": value}, configured()).eligible is allowed


def test_flat_group_is_literal():
    assert evaluate_mapping({"groups": ["data-team"]}, configured(value="data-team")).roles == ("read",)


@pytest.mark.parametrize("verified", [None, False, "true", 1, True])
def test_hd_requires_boolean_verified_email(verified):
    assert evaluate_mapping(
        {"hd": "example.com", "email_verified": verified}, configured("hd", "example.com")
    ).eligible is (verified is True)


@pytest.mark.parametrize("verified", [None, False, "true", 1, True])
def test_email_rule_requires_boolean_verified_email(verified):
    claims = {"email": "boss@corp.example", "email_verified": verified}
    result = evaluate_mapping(claims, configured("email", "boss@corp.example", roles=[], admin=True))
    assert result.eligible is (verified is True)
    assert result.admin is (verified is True)


def test_unverified_email_does_not_block_other_rules():
    cfg = configured("email", "boss@corp.example", roles=[], admin=True)
    cfg["auth"]["oidc"]["role_mapping"]["rules"].append({"claim": "groups", "value": "readers", "roles": ["read"]})
    result = evaluate_mapping({"email": "boss@corp.example", "groups": ["readers"]}, cfg)
    assert (result.roles, result.admin, result.matched_rules) == (("read",), False, 1)


def test_entra_overage_requires_another_effective_rule(caplog):
    claims = {"groups": ["/team/sub"], "_claim_names": {"groups": "source"}}
    assert not evaluate_mapping(claims, configured()).eligible
    assert "overage" in caplog.text
    assert evaluate_mapping({**claims, "roles": "admin"}, configured("roles", "admin", roles=[], admin=True)).admin


def test_dotted_union_and_unknown_roles():
    cfg = configured("realm_access.roles", "admin", roles=["missing"], admin=False)
    assert not evaluate_mapping({"realm_access": {"roles": ["admin"]}}, cfg).eligible
    cfg["auth"]["oidc"]["role_mapping"]["rules"].append({"claim": "groups", "value": "reader", "roles": ["read"]})
    assert evaluate_mapping({"groups": "reader"}, cfg).roles == ("read",)


@given(st.lists(st.text(max_size=25), max_size=15))
def test_mapping_never_grants_unconfigured_role(groups):
    result = evaluate_mapping({"groups": groups}, configured())
    assert set(result.roles) <= {"read"}
    assert result.admin is False


@pytest.mark.parametrize(
    "claim,groups_claim,allowed",
    [
        ("sub", "groups", True),
        ("email", "groups", True),
        ("hd", "groups", True),
        ("groups", "groups", True),
        ("roles", "groups", True),
        ("realm_access.roles", "groups", True),
        ("resource_access.asm.roles", "groups", True),
        ("groups_flat", "groups_flat", True),
        ("cognito:groups", "cognito:groups", True),
        ("groups_flat", "groups", False),
        ("preferred_username", "groups", False),
        ("name", "groups", False),
        ("nickname", "groups", False),
        ("department", "groups", False),
        ("email.x", "groups", False),
        ("resource_access.a.b.roles", "groups", False),
        ("resource_access..roles", "groups", False),
        ("preferred_username", "preferred_username", False),
        ("upn", "upn", False),
        ("address.groups", "address.groups", False),
        ("nickname#en", "nickname#en", False),
        ("name#ja-Kana-JP", "name#ja-Kana-JP", False),
        (None, "groups", False),
    ],
)
def test_rule_claim_allowlist(claim, groups_claim, allowed):
    assert rule_claim_allowed(claim, groups_claim) is allowed


@pytest.mark.parametrize(
    "groups_claim,allowed",
    [
        ("groups", True),
        ("groups_flat", True),
        ("cognito:groups", True),
        ("name", False),
        ("email.groups", False),
        ("nickname#en", False),
        ("name#ja-Kana-JP", False),
        ("address#en.groups", False),
    ],
)
def test_groups_claim_allowed(groups_claim, allowed):
    assert groups_claim_allowed(groups_claim) is allowed


@pytest.mark.parametrize(
    "claim,claims",
    [
        ("preferred_username", {"preferred_username": "boss"}),
        ("nickname", {"nickname": "boss"}),
        ("department", {"department": "boss"}),
        ("resource_access.a.b.roles", {"resource_access": {"a": {"b": {"roles": ["boss"]}}}}),
    ],
)
def test_unvalidated_rule_on_a_disallowed_claim_never_grants(claim, claims, caplog):
    # evaluate_mapping is only reached with validated config; it still fails closed on its own.
    result = evaluate_mapping(claims, configured(claim, "boss", admin=True))
    assert (result.eligible, result.admin, result.matched_rules) == (False, False, 0)
    assert "disallowed claim" in caplog.text


def test_custom_groups_claim_grants_only_when_configured():
    cfg = configured("groups_flat", "data-team")
    claims = {"groups_flat": ["data-team"]}
    assert not evaluate_mapping(claims, cfg).eligible
    cfg["auth"]["oidc"]["groups_claim"] = "groups_flat"
    assert evaluate_mapping(claims, cfg).roles == ("read",)
    # A user-editable groups_claim never unlocks its own rule.
    cfg = configured("nickname", "data-team")
    cfg["auth"]["oidc"]["groups_claim"] = "nickname"
    assert not evaluate_mapping({"nickname": "data-team"}, cfg).eligible
