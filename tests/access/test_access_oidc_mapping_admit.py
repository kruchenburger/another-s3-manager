"""M1: the `admit: true` mapping rule (ASM-92)."""

import pytest

from another_s3_manager import access
from another_s3_manager.access.oidc.mapping import evaluate_mapping


def with_rules(*rules):
    return {"roles": [{"name": "read"}, {"name": "write"}], "auth": {"oidc": {"role_mapping": {"rules": list(rules)}}}}


ADMIT = {"claim": "groups", "value": "staff", "admit": True}
READ = {"claim": "groups", "value": "readers", "roles": ["read"]}


@pytest.mark.parametrize(
    "groups,roles,admin,admitted,eligible",
    [
        (["staff"], (), False, True, True),
        (["readers"], ("read",), False, False, True),
        (["staff", "readers"], ("read",), False, True, True),
        (["other"], (), False, False, False),
    ],
)
def test_admit_combines_with_other_rules(groups, roles, admin, admitted, eligible):
    result = evaluate_mapping({"groups": groups}, with_rules(ADMIT, READ))
    assert (result.roles, result.admin, result.admitted, result.eligible) == (roles, admin, admitted, eligible)


def test_mixed_rule_grants_roles_and_unknown_roles_still_admit():
    mixed = {"claim": "groups", "value": "staff", "roles": ["write", "gone"], "admit": True}
    assert evaluate_mapping({"groups": ["staff"]}, with_rules(mixed)).roles == ("write",)
    unknown = {"claim": "groups", "value": "staff", "roles": ["gone"], "admit": True}
    result = evaluate_mapping({"groups": ["staff"]}, with_rules(unknown))
    assert (result.roles, result.admitted, result.eligible) == ((), True, True)
    without = {"claim": "groups", "value": "staff", "roles": ["gone"]}
    assert evaluate_mapping({"groups": ["staff"]}, with_rules(without)).eligible is False


@pytest.mark.parametrize("verified,admitted", [(True, True), (False, False), (None, False)])
def test_admit_on_email_needs_email_verified(verified, admitted):
    rule = {"claim": "email", "value": "a@corp.example", "admit": True}
    claims = {"email": "a@corp.example"}
    if verified is not None:
        claims["email_verified"] = verified
    assert evaluate_mapping(claims, with_rules(rule)).admitted is admitted


@pytest.mark.parametrize(
    "rule,valid",
    [
        ({"claim": "groups", "value": "x", "admit": True}, True),
        ({"claim": "groups", "value": "x", "roles": [], "admit": True}, True),
        ({"claim": "groups", "value": "x", "admit": False}, False),
        ({"claim": "groups", "value": "x"}, False),
        ({"claim": "groups", "value": "x", "roles": []}, False),
        ({"claim": "groups", "value": "x", "admit": "true"}, False),
        ({"claim": "groups", "value": "x", "admit": 1}, False),
    ],
)
def test_settings_accept_admit_only_rules_and_refuse_empty_ones(rule, valid):
    config = {"auth": {"oidc": {"role_mapping": {"rules": [rule]}}}}
    if valid:
        access.oidc_settings(config)
    else:
        with pytest.raises(ValueError):
            access.oidc_settings(config)


@pytest.mark.parametrize(
    "rule,effect",
    [
        ({"admit": True}, True),
        ({"admin": True}, True),
        ({"roles": ["a"]}, True),
        ({"roles": [], "admit": False, "admin": False}, False),
        ({}, False),
    ],
)
def test_rule_has_effect(rule, effect):
    assert access.rule_has_effect(rule) is effect


@pytest.mark.parametrize("value", [True, False])
def test_email_linking_is_a_boolean_setting(value):
    assert access.oidc_settings({"auth": {"oidc": {"email_linking": value}}}).email_linking is value
    for bad in ("true", 1, None):
        with pytest.raises(ValueError):
            access.oidc_settings({"auth": {"oidc": {"email_linking": bad}}})
