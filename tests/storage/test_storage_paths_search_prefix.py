"""Storage path rule: server-side name-search prefix (a literal S3 key-name prefix)."""

import pytest

from another_s3_manager import storage


def test_storage_search_prefix_trims_and_passes_literals():
    assert storage.search_prefix("  4f2a  ") == "4f2a"
    # `..` and `/` are legal literal S3 key bytes — they pass through.
    assert storage.search_prefix("a/b") == "a/b"
    assert storage.search_prefix("..x") == "..x"


def test_storage_search_prefix_empty_is_empty():
    assert storage.search_prefix("") == ""
    assert storage.search_prefix("   ") == ""


def test_storage_search_prefix_rejects_control_chars():
    with pytest.raises(ValueError):
        storage.search_prefix("a\x00b")
    with pytest.raises(ValueError):
        storage.search_prefix("a\x1fb")


def test_storage_search_prefix_none_is_empty():
    assert storage.search_prefix(None) == ""
