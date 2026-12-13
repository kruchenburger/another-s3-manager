"""Early role-name checks and late file-role normalization."""

import pytest

from another_s3_manager import accounts


def test_only_new_names_must_be_unique_and_clean():
    roles = [{"name": " legacy,"}, {"name": " legacy,"}, {"name": "x"}, {"name": "X"}]
    assert accounts.validate_role_names(roles, {" legacy,"}) == {" legacy,", "x", "X"}
    with pytest.raises(ValueError) as error:
        accounts.validate_role_names(roles + [{"name": "x"}], {" legacy,"})
    assert str(error.value) == "Duplicate role name: 'x'"


@pytest.mark.parametrize("name", [None, 42, "", " x", "x ", "a,b"])
def test_invalid_new_name(name):
    with pytest.raises(ValueError) as error:
        accounts.validate_role_names([{"name": name}], set())
    assert str(error.value) == f"Invalid role name: {name!r}"


@pytest.mark.parametrize(
    "fields,detail",
    [
        ({}, "Role must have 'name' and 'type'"),
        ({"type": "profile"}, "profile type requires 'profile_name'"),
        ({"type": "assume_role"}, "assume_role type requires 'role_arn'"),
        ({"type": "credentials"}, "credentials type requires 'access_key_id'"),
        ({"type": "credentials", "access_key_id": " "}, "access_key_id cannot be empty"),
        (
            {"type": "credentials", "access_key_id": "not-an-aws-id"},
            "Invalid access_key_id format. AWS access keys should start with AKIA and be 20 characters long",
        ),
        ({"type": "s3_compatible"}, "s3_compatible type requires 'access_key_id'"),
        ({"type": "s3_compatible", "access_key_id": ""}, "s3_compatible type requires 'endpoint_url'"),
        ({"type": "s3_compatible", "access_key_id": "id", "endpoint_url": " "}, "endpoint_url cannot be empty"),
    ],
)
def test_role_field_errors_in_order(fields, detail):
    with pytest.raises(ValueError) as error:
        accounts.validate_role_definition({"name": "a", **fields})
    assert str(error.value) == detail


def test_trims_fields_and_only_checks_aws_format_for_credentials():
    key = "AKIA" + "A" * 16
    credentials = {"name": "a", "type": "credentials", "access_key_id": f" {key} "}
    compat = {"name": "other", "type": "s3_compatible", "access_key_id": " id ", "endpoint_url": " https://s3.test "}
    accounts.validate_role_definition(credentials)
    accounts.validate_role_definition(compat)
    assert credentials["access_key_id"] == key
    assert (compat["access_key_id"], compat["endpoint_url"]) == ("id", "https://s3.test")


@pytest.mark.parametrize(
    "fields", [{"type": "custom"}, {"type": "profile", "profile_name": ""}, {"type": "assume_role", "role_arn": None}]
)
def test_legacy_types_and_presence_only_checks(fields):
    role = {"name": "a", **fields}
    accounts.validate_role_definition(role)
    assert role == {"name": "a", **fields}
