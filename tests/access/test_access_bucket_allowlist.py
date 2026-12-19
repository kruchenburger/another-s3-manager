import pytest

from another_s3_manager.access import AccessDenied, allows_no_bucket, require_bucket
from another_s3_manager.access.policies import bucket_is_allowed


@pytest.mark.parametrize(
    "role_config,expected",
    [
        ({}, True),
        ({"allowed_buckets": []}, False),
        ({"allowed_buckets": None}, True),
        ({"allowed_buckets": ["data"]}, True),
        ({"allowed_buckets": ["team-data"]}, False),
        ({"allowed_buckets": ["other"]}, False),
    ],
)
def test_bucket_allowlist_is_unrestricted_only_when_missing_or_null(role_config, expected):
    assert bucket_is_allowed(role_config, "data") is expected


@pytest.mark.parametrize("value", ["team-data", "data", "", 0, False, 1, {}, {"data": True}, ("data",)])
def test_non_list_allowlist_denies_access(value):
    assert bucket_is_allowed({"allowed_buckets": value}, "data") is False


@pytest.mark.parametrize("value,expected", [([], True), (None, False), (["data"], False), ("", False), (0, False)])
def test_only_an_empty_list_is_no_buckets(value, expected):
    assert allows_no_bucket({"allowed_buckets": value}) is expected
    assert allows_no_bucket({}) is False


@pytest.mark.parametrize("user", [{"is_admin": True}, {"allowed_roles": ["role"]}])
def test_bucket_denial_has_storage_compatible_message_even_for_admin(user):
    with pytest.raises(AccessDenied) as caught:
        require_bucket("role", "private", user, {"roles": [{"name": "role", "allowed_buckets": ["public"]}]})
    assert caught.value.code == "bucket_not_allowed"
    assert str(caught.value) == "bucket 'private' not in allowed_buckets for role 'role'"


def test_allowed_bucket_passes_after_separate_role_check():
    assert require_bucket("role", "public", {}, {"roles": [{"name": "role", "allowed_buckets": ["public"]}]}) is None
