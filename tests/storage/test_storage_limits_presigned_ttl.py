"""Storage limit rule: presigned-link lifetime grant (web rejects, MCP clamps)."""

import pytest

from another_s3_manager import storage


def test_storage_presigned_ttl_reject_default_when_omitted():
    assert storage.grant_presigned_ttl(None, default_ttl=900, max_ttl=3600, out_of_range="reject") == 900


@pytest.mark.parametrize("requested", [60, 61, 3599, 3600])
def test_storage_presigned_ttl_reject_bounds_inclusive(requested):
    assert storage.grant_presigned_ttl(requested, default_ttl=900, max_ttl=3600, out_of_range="reject") == requested


@pytest.mark.parametrize("requested", [0, 59, 3601])
def test_storage_presigned_ttl_reject_out_of_range_carries_bounds(requested):
    with pytest.raises(storage.PresignedTtlOutOfRange) as caught:
        storage.grant_presigned_ttl(requested, default_ttl=900, max_ttl=3600, out_of_range="reject")
    assert (caught.value.minimum, caught.value.maximum) == (60, 3600)
    assert not isinstance(caught.value, ValueError)


@pytest.mark.parametrize("requested,expected", [(1, 60), (59, 60), (60, 60), (3600, 3600), (999_999, 3600)])
def test_storage_presigned_ttl_clamp_floor_and_ceiling(requested, expected):
    assert storage.grant_presigned_ttl(requested, max_ttl=3600, out_of_range="clamp") == expected


# I2: an omitted value gets the default clamped into [floor, max] in both modes.
@pytest.mark.parametrize("mode", ["reject", "clamp"])
@pytest.mark.parametrize("default_ttl,expected", [(30, 60), (60, 60), (900, 900), (7200, 3600)])
def test_storage_presigned_ttl_default_clamped_into_range(mode, default_ttl, expected):
    assert storage.grant_presigned_ttl(None, default_ttl=default_ttl, max_ttl=3600, out_of_range=mode) == expected


def test_storage_clamp_presigned_ttl_floor_wins_over_tiny_max():
    assert storage.clamp_presigned_ttl(10, 30) == 60
