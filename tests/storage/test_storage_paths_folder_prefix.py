"""Storage path rules: folder path, the trailing-slash prefix rule and the delete target."""

import pytest

from another_s3_manager import storage


@pytest.mark.parametrize("raw", ["", "docs", "docs/sub/", "  docs  ", "фото/отпуск"])
def test_storage_folder_path_strict_matches_object_key(raw):
    assert storage.folder_path(raw, mode="strict") == storage.object_key(raw, mode="strict")


def test_storage_folder_path_strict_rejects_like_object_key():
    with pytest.raises(storage.InvalidPath, match="path traversal not allowed"):
        storage.folder_path("/docs", mode="strict")
    with pytest.raises(storage.InvalidPath, match="contains invalid characters"):
        storage.folder_path("do\x01cs", mode="strict")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("", ""),
        ("/", ""),
        ("docs/", "docs"),
        ("/docs/", "docs"),
        (" docs ", " docs "),
        ("a/../b", "a/../b"),
        ("a\x01", "a\x01"),
    ],
)
def test_storage_folder_path_lenient_strips_slashes_only(raw, expected):
    assert storage.folder_path(raw, mode="lenient") == expected


def test_storage_folder_prefix_root_and_nested():
    assert storage.folder_prefix("") == ""
    assert storage.folder_prefix("docs") == "docs/"
    assert storage.folder_prefix("docs/sub") == "docs/sub/"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("file.txt", "file.txt"),
        ("folder/", "folder/"),
        # The folder signal is the raw value's LAST character (L1): "a/ " or "logs/\n" is a key.
        ("folder/ ", "folder"),
        ("logs/\n", "logs"),
        ("a/\t", "a"),
        ("folder//", "folder/"),
        (" a/b.txt ", "a/b.txt"),
    ],
)
def test_storage_delete_target_strict_restores_directory_slash(raw, expected):
    assert storage.delete_target(raw, mode="strict") == expected


@pytest.mark.parametrize("raw", ["", "   "])
def test_storage_delete_target_strict_rejects_root(raw):
    with pytest.raises(storage.InvalidPath) as caught:
        storage.delete_target(raw, mode="strict")
    assert caught.value.code == "ROOT_PATH"
    assert str(caught.value) == "Cannot delete root path"
    # A bare "/" is a traversal attempt, not the root rule.
    with pytest.raises(storage.InvalidPath, match="path traversal not allowed"):
        storage.delete_target("/", mode="strict")


@pytest.mark.parametrize("raw", ["", "/", " a ", "a/../b", "dir/"])
def test_storage_delete_target_lenient_is_byte_exact(raw):
    assert storage.delete_target(raw, mode="lenient") == raw


def test_storage_folder_path_strict_allows_dot_pairs_inside_names():
    assert storage.folder_path("a..b/", mode="strict") == "a..b"
    assert storage.delete_target("a..b/", mode="strict") == "a..b/"
    with pytest.raises(storage.InvalidPath, match="path traversal not allowed"):
        storage.delete_target("a/../", mode="strict")
