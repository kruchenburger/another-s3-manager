"""Password requirement settings are distinct from checking a password."""

import pytest

from another_s3_manager import access


@pytest.mark.parametrize(
    "field",
    [
        "password_min_length",
        "password_min_uppercase",
        "password_min_lowercase",
        "password_min_digits",
        "password_min_special",
    ],
)
def test_policy_bounds_and_conversion(field):
    old = {field: 4}
    for invalid, reason in (
        (None, "an integer"),
        ("x", "an integer"),
        (-1, "between 0 and 50"),
        (51, "between 0 and 50"),
    ):
        with pytest.raises(ValueError) as error:
            access.validate_policy_settings({field: invalid}, old)
        assert str(error.value) == f"{field} must be {reason}"
    for raw, expected in (("0", 0), (50, 50), (True, 1), (2.9, 2)):
        candidate = {field: raw}
        access.validate_policy_settings(candidate, old)
        assert type(candidate[field]) is int and candidate[field] == expected


def test_omissions_keep_non_null_values_verbatim():
    candidate = {}
    access.validate_policy_settings(
        candidate, {"password_min_length": "9", "password_min_digits": None, "password_min_special": 0}
    )
    assert candidate == {"password_min_length": "9", "password_min_special": 0}


def test_policy_order_is_independent_of_payload_order():
    with pytest.raises(ValueError) as error:
        access.validate_policy_settings({"password_min_special": 51, "password_min_uppercase": None}, {})
    assert str(error.value) == "password_min_uppercase must be an integer"
