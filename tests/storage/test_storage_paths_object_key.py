"""Storage path rule: exact object key (strict = web rule, lenient = today's MCP rule)."""

import pytest

from another_s3_manager import storage

# -----------------------------------------------------------------------------
# object_key strict (the web rule)
# -----------------------------------------------------------------------------


def test_storage_object_key_strict_normalizes_and_trims():
    # Leading `/` is now treated as a path-traversal attempt (blocks escape from
    # the bucket-key namespace). Only trailing slashes and whitespace are stripped.
    assert storage.object_key("folder/sub/file.txt/", mode="strict") == "folder/sub/file.txt"
    with pytest.raises(ValueError, match="path traversal"):
        storage.object_key("/folder/sub/file.txt/", mode="strict")


def test_storage_object_key_strict_empty_returns_empty():
    assert storage.object_key("", mode="strict") == ""
    assert storage.object_key(None, mode="strict") == ""


def test_storage_object_key_strict_raises_on_traversal():
    with pytest.raises(ValueError, match="path traversal not allowed"):
        storage.object_key("../secret.txt", mode="strict")


def test_storage_object_key_strict_blocks_leading_slash_with_whitespace():
    """REGRESSION: ' /etc/passwd' (space + slash) must NOT bypass the leading-`/` guard.
    Previously whitespace was stripped AFTER the startswith check, leaving the slash
    to be silently removed by strip('/')."""
    with pytest.raises(ValueError, match="path traversal not allowed"):
        storage.object_key(" /etc/passwd", mode="strict")
    with pytest.raises(ValueError, match="path traversal not allowed"):
        storage.object_key("\t/etc/passwd", mode="strict")
    with pytest.raises(ValueError, match="path traversal not allowed"):
        storage.object_key("  /folder/file.txt", mode="strict")


def test_storage_object_key_strict_raises_on_invalid_chars():
    # `<` and `>` are valid in S3 keys — only ASCII control chars are blocked.
    # Verify that a genuine control char still raises.
    with pytest.raises(ValueError, match="contains invalid characters"):
        storage.object_key("folder/bad\x00file.txt", mode="strict")


# -----------------------------------------------------------------------------
# object_key strict — relaxed S3-key character set (regression tests for valid chars)
# -----------------------------------------------------------------------------


def test_storage_object_key_strict_allows_colon():
    """S3 keys with ISO-8601 timestamps like '2026-04-30T15:00:00.log' are valid."""
    assert storage.object_key("logs/2026-04-30T15:00:00.log", mode="strict") == "logs/2026-04-30T15:00:00.log"


def test_storage_object_key_strict_allows_hash():
    """`#` is valid in S3 keys (used in URL anchors but fine in object names)."""
    assert storage.object_key("notes/draft#1.md", mode="strict") == "notes/draft#1.md"


def test_storage_object_key_strict_allows_question_mark():
    """`?` is valid in S3 keys (commonly seen in cached query-string filenames)."""
    assert storage.object_key("cache/page?id=1.html", mode="strict") == "cache/page?id=1.html"


def test_storage_object_key_strict_allows_ampersand_and_equals():
    """`&` and `=` are valid in S3 keys."""
    assert storage.object_key("a=b&c=d.txt", mode="strict") == "a=b&c=d.txt"


def test_storage_object_key_strict_allows_unicode():
    """S3 keys are UTF-8; emojis and non-Latin scripts must work."""
    assert storage.object_key("фото/отпуск 🏖️.jpg", mode="strict") == "фото/отпуск 🏖️.jpg"


def test_storage_object_key_strict_allows_spaces():
    """S3 keys with spaces are extremely common (browser-saved filenames)."""
    assert storage.object_key("My Documents/report final.pdf", mode="strict") == "My Documents/report final.pdf"


def test_storage_object_key_strict_still_blocks_path_traversal():
    """`..` segments are the actual security risk we must block."""
    with pytest.raises(ValueError, match="path traversal"):
        storage.object_key("../etc/passwd", mode="strict")


def test_storage_object_key_strict_still_blocks_leading_slash():
    """Leading `/` would let user escape the bucket-key namespace."""
    with pytest.raises(ValueError, match="path traversal"):
        storage.object_key("/etc/passwd", mode="strict")


def test_storage_object_key_strict_still_blocks_null_byte():
    """Null bytes never appear in legitimate S3 keys and indicate injection."""
    with pytest.raises(ValueError, match="invalid characters"):
        storage.object_key("file\x00.txt", mode="strict")


def test_storage_object_key_strict_still_blocks_control_chars():
    """ASCII control chars (`\\x01-\\x1f`) are not valid in S3 keys."""
    with pytest.raises(ValueError, match="invalid characters"):
        storage.object_key("file\x01.txt", mode="strict")


@pytest.mark.parametrize("raw", ["/a", "a/../b", " a ", "a\x01", "a/"])
def test_storage_object_key_lenient_is_byte_exact(raw):
    assert storage.object_key(raw, mode="lenient") == raw


@pytest.mark.parametrize("raw", ["a..b.txt", "dir..x/file", "..hidden", "notes/v1..v2.md", "a../b"])
def test_storage_object_key_strict_allows_dot_pairs_inside_names(raw):
    # ".." is refused only as a whole path segment (owner decision D3, 1.3.4).
    assert storage.object_key(raw, mode="strict") == raw


@pytest.mark.parametrize("raw", ["..", "a/..", "a/../b", "../a", "a/../"])
def test_storage_object_key_strict_rejects_dot_dot_segment(raw):
    with pytest.raises(storage.InvalidPath) as caught:
        storage.object_key(raw, mode="strict")
    assert caught.value.code == "PATH_TRAVERSAL"
    assert str(caught.value) == "Invalid path: path traversal not allowed"


def test_storage_object_key_strict_key_length_limit():
    assert storage.object_key("😀" * 256, mode="strict") == "😀" * 256  # exactly 1024 UTF-8 bytes
    assert storage.object_key("x" * 1024 + "/", mode="strict") == "x" * 1024
    with pytest.raises(storage.InvalidPath) as caught:
        storage.object_key("x" * 1025, mode="strict")
    assert caught.value.code == "KEY_TOO_LONG"
    assert str(caught.value) == "Invalid path: key is longer than 1024 bytes"


def test_storage_object_key_strict_rejects_unencodable_text():
    with pytest.raises(storage.InvalidPath) as caught:
        storage.object_key("a\ud800b", mode="strict")
    assert caught.value.code == "PATH_INVALID_CHARS"


# L4: MCP object tools refuse a folder key instead of silently stripping its slash.
@pytest.mark.parametrize("raw", ["folder/", "a/b/", "folder//", "folder/ ", " x/ "])
def test_storage_object_key_refuses_folder_key_when_asked(raw):
    with pytest.raises(storage.InvalidPath) as caught:
        storage.object_key(raw, mode="strict", allow_folder_key=False)
    assert caught.value.code == "FOLDER_KEY"
    assert str(caught.value) == 'Invalid path: a key ending in "/" is a folder, not an object'
    # The default (web) keeps stripping the slash.
    assert storage.object_key(raw, mode="strict") == raw.strip().strip("/")


def test_storage_object_key_folder_key_check_runs_after_traversal():
    assert storage.object_key("a..b.txt", mode="strict", allow_folder_key=False) == "a..b.txt"
    assert storage.object_key("", mode="strict", allow_folder_key=False) == ""
    for raw in ("/", "/a/", "a/../"):
        with pytest.raises(storage.InvalidPath) as caught:
            storage.object_key(raw, mode="strict", allow_folder_key=False)
        assert caught.value.code == "PATH_TRAVERSAL"
