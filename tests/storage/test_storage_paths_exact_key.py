"""Storage path rules: exact (byte-preserving) keys and names used by moves and folders."""

import pytest

from another_s3_manager import storage


@pytest.mark.parametrize("name", ["новая 📁", "#+%"])
def test_storage_new_name_valid(name):
    assert storage.new_name(name) == name


@pytest.mark.parametrize("name", ["", ".", "..", "a..b", "a/b", " x", "x ", "x\n", "a" * 256])
def test_storage_new_name_invalid(name):
    with pytest.raises(ValueError):
        storage.new_name(name)


def test_storage_exact_key_and_destination_mapping():
    assert storage.exact_key("a..b/é 📁 ") == "a..b/é 📁 "
    assert storage.destination_key("dest", "a..b/é 📁 ", "file") == "dest/é 📁 "
    assert storage.destination_key("", "a/b", "folder", "new") == "new/"
    assert storage.is_same_or_descendant("a/b", "a/b")
    assert storage.is_same_or_descendant("a/b/c", "a/b")
    assert not storage.is_same_or_descendant("a/bc", "a/b")


@pytest.mark.parametrize("key", ["", "/a", "a/../b", "a\x7f", "😀" * 257])
def test_storage_exact_key_invalid(key):
    with pytest.raises(ValueError):
        storage.exact_key(key)


def test_storage_exact_key_utf8_boundary():
    assert storage.exact_key("😀" * 256) == "😀" * 256
    with pytest.raises(ValueError):
        storage.destination_key("x", "😀" * 256, "file")


def test_storage_new_folder_path_dot_dot_first():
    # ".." anywhere is refused with its own code before the exact-key checks run.
    for path in ("a..b", "a/../b", "../x"):
        with pytest.raises(storage.InvalidPath) as caught:
            storage.new_folder_path(path)
        assert str(caught.value) == "NAME_DOT_DOT"
    assert storage.new_folder_path("docs/new") == "docs/new"


def test_storage_check_folder_path_without_dot_dot_precheck():
    # Without the precheck a ".." segment is reported as an invalid key (new_folder_path: NAME_DOT_DOT).
    with pytest.raises(storage.InvalidPath) as caught:
        storage.check_folder_path("a/../b")
    assert str(caught.value) == "INVALID_KEY"
    with pytest.raises(storage.InvalidPath) as caught:
        storage.check_folder_path("x" * 1020 + "/abcd")
    assert str(caught.value) == "KEY_TOO_LONG"
    assert storage.check_folder_path("docs/new") == "docs/new"
