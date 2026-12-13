"""Storage pagination rule: each request asks for the remaining budget; S3's token resumes the walk."""

import pytest
from tests.fake_listing_s3 import ListingS3, walk

from another_s3_manager import storage

ADMIN = {"username": "admin", "is_admin": True, "allowed_roles": []}


# --- the pure rule ---


@pytest.mark.parametrize(
    "limit,collected,max_page,expected",
    [(1500, 0, 1000, 1000), (1500, 1000, 1000, 500), (1500, 1500, 1000, 0), (3, 5, 1000, 0), (7, 2, 1000, 5)],
)
def test_storage_pagination_remaining_page_size(limit, collected, max_page, expected):
    assert storage.remaining_page_size(limit, collected, max_page) == expected


def test_storage_pagination_remaining_page_size_defaults_to_s3_ceiling():
    assert storage.S3_MAX_PAGE_SIZE == 1000
    assert storage.remaining_page_size(10_000, 0) == 1000


def test_storage_pagination_s3_done_means_not_truncated_even_when_budget_is_full():
    step = storage.page_continuation(s3_truncated=False, s3_next_token=None, collected=10, limit=10)
    assert step == storage.PageContinuation(done=True, is_truncated=False, next_token=None)


def test_storage_pagination_budget_full_stops_with_s3_token():
    step = storage.page_continuation(s3_truncated=True, s3_next_token="T", collected=10, limit=10)
    assert step == storage.PageContinuation(done=True, is_truncated=True, next_token="T")


def test_storage_pagination_budget_left_continues_with_s3_token():
    step = storage.page_continuation(s3_truncated=True, s3_next_token="T", collected=4, limit=10)
    assert step == storage.PageContinuation(done=False, is_truncated=True, next_token="T")


def test_storage_pagination_request_bound_stops_with_s3_token():
    step = storage.page_continuation(s3_truncated=True, s3_next_token="T", collected=4, limit=10, out_of_requests=True)
    assert step == storage.PageContinuation(done=True, is_truncated=True, next_token="T")


def test_storage_pagination_truncated_without_token_stops_instead_of_restarting():
    step = storage.page_continuation(s3_truncated=True, s3_next_token=None, collected=4, limit=10)
    assert step.done and step.is_truncated and step.next_token is None


# --- regression through the recursive listing (audit H01) ---


def _recursive(monkeypatch, fake):
    from another_s3_manager import s3_client

    monkeypatch.setattr(s3_client, "get_s3_client", lambda role_name=None: fake)

    def list_page(max_keys, continuation_token):
        return s3_client.list_objects_recursive_for_role(
            "Default", "bucket", "", ADMIN, max_keys=max_keys, continuation_token=continuation_token
        )

    return list_page


def test_storage_recursive_walk_returns_every_key_exactly_once(monkeypatch):
    all_keys = [f"k{i:05d}" for i in range(2200)]
    fake = ListingS3(all_keys)

    keys, pages = walk(_recursive(monkeypatch, fake), limit=1500)

    assert keys == all_keys
    assert [p["key_count"] for p in pages] == [1500, 700]
    # Every request asks for at most the remaining budget.
    assert [c["MaxKeys"] for c in fake.calls] == [1000, 500, 1000]


def test_storage_recursive_exactly_full_last_page_is_not_truncated(monkeypatch):
    fake = ListingS3(["a", "b"])

    page = _recursive(monkeypatch, fake)(max_keys=2, continuation_token=None)

    assert page["key_count"] == 2
    assert page["is_truncated"] is False
    assert page["next_continuation_token"] is None


def test_storage_recursive_folder_markers_are_skipped_without_losing_files(monkeypatch):
    all_keys = ["a/", "a/1", "a/2", "a/3", "b/", "b/4"]
    fake = ListingS3(all_keys)

    keys, _ = walk(_recursive(monkeypatch, fake), limit=2)

    assert keys == ["a/1", "a/2", "a/3", "b/4"]
