"""Access policy: the MCP read cap."""

import pytest

from another_s3_manager import access


@pytest.mark.parametrize("token_cap,global_cap,expected", [(100, 50, 50), (50, 100, 50), (70, 70, 70)])
def test_access_effective_read_cap_is_min_of_token_and_global(token_cap, global_cap, expected):
    assert access.effective_read_cap(token_cap, global_cap) == expected


@pytest.mark.parametrize(
    "value,expected", [(0, False), (1, True), (10_485_760, True), (10_485_761, False), (-1, False)]
)
def test_access_read_cap_range_bounds(value, expected):
    assert access.read_cap_in_range(value) is expected


def test_access_read_cap_constants_match_schema():
    # Must equal the api_tokens CHECK constraint (models.py) and the token schema defaults.
    assert access.DEFAULT_TOKEN_READ_BYTES == 1048576
    assert access.MAX_READ_BYTES_CEILING == 10485760
    from another_s3_manager import api_tokens

    assert api_tokens._MAX_READ_BYTES_CEILING == 10485760
