import pytest

from another_s3_manager import accounts


@pytest.mark.parametrize(
    "value",
    [
        "team-data",
        "",
        42,
        0,
        False,
        {},
        {"team-data": True},
        ["team-data", 1],
        ["team-data", None],
        ["bad_name"],
        ["  "],
        ["ab"],
        ["a" * 64],
        ["team-data", "team-data"],
        ["team-data", " team-data "],
        ["team-data", "TEAM-DATA"],
    ],
)
def test_invalid_allowed_buckets_are_rejected(value):
    with pytest.raises(ValueError, match="allowed_buckets"):
        accounts.validate_allowed_buckets(value)


def test_unrestricted_values_are_preserved():
    assert accounts.validate_allowed_buckets(None) is None
    assert accounts.validate_allowed_buckets([]) == []


def test_bucket_names_are_normalized_in_order_without_mutating_input():
    names = [" Team-Data ", "archive.2026"]
    assert accounts.validate_allowed_buckets(names) == ["team-data", "archive.2026"]
    assert names == [" Team-Data ", "archive.2026"]
