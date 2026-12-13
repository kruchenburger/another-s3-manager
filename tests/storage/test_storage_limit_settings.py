"""Save-time Storage limits reject out-of-range settings instead of clamping them."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from another_s3_manager import access, storage


def test_lazy_loading_and_upload_size_have_different_coercion_rules():
    storage.validate_lazy_loading(False)
    with pytest.raises(storage.InvalidLimitSetting, match="enable_lazy_loading must be a boolean"):
        storage.validate_lazy_loading(1)
    storage.validate_max_file_size("1024")
    with pytest.raises(storage.InvalidLimitSetting) as error:
        storage.validate_max_file_size(1023)
    assert str(error.value) == "max_file_size must be at least 1024 bytes (1KB)"
    with pytest.raises(storage.InvalidLimitSetting, match="max_file_size must be a valid integer"):
        storage.validate_max_file_size(None)


@pytest.mark.parametrize("value", [True, False, 0, -1, 1.0, " 1", "+1", None])
def test_move_requires_positive_digits(value):
    with pytest.raises(storage.InvalidLimitSetting, match="move_max_objects must be a positive integer"):
        storage.validate_move_max_objects(value)


def test_move_and_client_load_normalize_input():
    assert storage.validate_move_max_objects("001") == 1
    assert storage.validate_max_client_load(" 200000 ") == 200000
    assert storage.validate_max_client_load(True) == 1
    with pytest.raises(storage.InvalidLimitSetting, match="max_client_load must be a valid integer"):
        storage.validate_max_client_load("1.2")
    for value in (0, 200001):
        with pytest.raises(storage.InvalidLimitSetting, match="max_client_load must be between 1 and 200000"):
            storage.validate_max_client_load(value)


@given(default=st.integers(60, 604800), maximum=st.integers(60, 604800))
def test_ttl_order_after_restoring_omitted_maximum(default, maximum):
    candidate = {"presigned_url_default_ttl": str(default)}
    old = {"presigned_url_max_ttl": maximum}
    if default > maximum:
        with pytest.raises(
            storage.InvalidLimitSetting, match="presigned_url_default_ttl cannot exceed presigned_url_max_ttl"
        ):
            storage.validate_ttl_settings(candidate, old, ceiling=604800)
    else:
        storage.validate_ttl_settings(candidate, old, ceiling=604800)
        assert candidate == {"presigned_url_default_ttl": default, "presigned_url_max_ttl": maximum}


def test_ttl_fields_precede_pair_check_and_use_supplied_ceiling():
    candidate = {"presigned_url_default_ttl": 59, "presigned_url_max_ttl": 121}
    with pytest.raises(storage.InvalidLimitSetting) as error:
        storage.validate_ttl_settings(candidate, {}, ceiling=120)
    assert str(error.value) == "presigned_url_default_ttl must be between 60 and 120 seconds"
    candidate["presigned_url_default_ttl"] = "60"
    with pytest.raises(storage.InvalidLimitSetting) as error:
        storage.validate_ttl_settings(candidate, {}, ceiling=120)
    assert str(error.value) == "presigned_url_max_ttl must be between 60 and 120 seconds"
    with pytest.raises(storage.InvalidLimitSetting, match="presigned_url_max_ttl must be a valid integer"):
        storage.validate_ttl_settings({"presigned_url_max_ttl": None}, {}, ceiling=120)


@pytest.mark.parametrize(
    "field,low,high",
    [
        ("mcp_global_max_read_bytes", 1, 10485760),
        ("mcp_summary_max_keys", 1000, 1000000),
        ("mcp_summary_prefix_scan_pages", 1, 200),
        ("mcp_list_page_size", 1, 10000),
        ("mcp_list_max_page_size", 1, 10000),
    ],
)
def test_mcp_limits_are_strict_inclusive_integers(field, low, high):
    for value in (low, high):
        storage.validate_mcp_limits({field: value}, read_cap_in_range=access.read_cap_in_range)
    for value in (low - 1, high + 1, True, str(low), float(low), None):
        with pytest.raises(storage.InvalidLimitSetting) as error:
            storage.validate_mcp_limits({field: value}, read_cap_in_range=access.read_cap_in_range)
        assert str(error.value) == f"{field} must be {low}..{high}"


def test_mcp_read_cap_uses_supplied_policy_before_page_sizes():
    with pytest.raises(storage.InvalidLimitSetting, match="mcp_global_max_read_bytes"):
        storage.validate_mcp_limits(
            {"mcp_list_page_size": 0, "mcp_global_max_read_bytes": 4}, read_cap_in_range=lambda n: n <= 3
        )
