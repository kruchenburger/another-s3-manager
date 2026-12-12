"""Storage limit rule: upload size."""

import pytest

from another_s3_manager import storage


def test_storage_upload_size_equal_to_limit_passes():
    assert storage.check_upload_size(1024, 1024) is None
    assert storage.check_upload_size(0, 1024) is None


def test_storage_upload_size_over_limit_raises_with_size_and_limit():
    with pytest.raises(storage.UploadTooLarge) as caught:
        storage.check_upload_size(1025, 1024)
    assert (caught.value.size, caught.value.limit) == (1025, 1024)
    # Not a ValueError: the adapters' `except ValueError` (400) mappings must never swallow it.
    assert not isinstance(caught.value, ValueError)
