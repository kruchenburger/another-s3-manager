"""Where the configuration key comes from, and how the default one is created (ASM-14)."""

import os
import stat

import pytest

from another_s3_manager import secret_files
from another_s3_manager.configuration import protection
from another_s3_manager.configuration.document import DocumentError, StoredDocument
from another_s3_manager.configuration.protection import KeySourceError

KEY_1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
KEY_2 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
EMPTY = StoredDocument({"roles": []})


@pytest.fixture
def data_dir(tmp_path):
    """An empty directory: the shared environment fixture keeps its config.json in tmp_path."""
    path = tmp_path / "keys"
    path.mkdir()
    return path


def ring_of(text, tmp_path):
    return protection.read_key_ring(protection.select_key_source({"ASM_CONFIG_KEY": text}, tmp_path))


def opens(document, ring):
    return protection.key_state(document, ring) == "available"


def protected_by(key, tmp_path):
    return protection.grant_endpoint_exception(EMPTY, ring_of(key, tmp_path))


def test_the_file_variable_wins_over_the_value_and_both_over_the_default(tmp_path):
    (tmp_path / "config.key").write_text(KEY_1)
    key_file = tmp_path / "mounted"
    key_file.write_text(KEY_2 + "\n")
    cases = [
        ({}, "config.key", KEY_1),
        ({"ASM_CONFIG_KEY": KEY_2}, "ASM_CONFIG_KEY", KEY_2),
        ({"ASM_CONFIG_KEY": KEY_1, "ASM_CONFIG_KEY_FILE": str(key_file)}, "ASM_CONFIG_KEY_FILE", KEY_2),
    ]
    for environ, name, key in cases:
        source = protection.select_key_source(environ, tmp_path)
        assert source.name == name
        assert opens(protected_by(key, tmp_path), protection.read_key_ring(source))


@pytest.mark.parametrize("separator", ["\n", "\r\n", " ", "\t", "\n\n  "])
def test_a_ring_is_whitespace_separated_newest_first(tmp_path, separator):
    ring = ring_of(f" {KEY_2}{separator}{KEY_1} ", tmp_path)
    assert opens(protected_by(KEY_1, tmp_path), ring) and opens(protected_by(KEY_2, tmp_path), ring)
    # New values are written under the first key alone.
    written = protection.grant_endpoint_exception(EMPTY, ring)
    assert opens(written, ring_of(KEY_2, tmp_path)) and not opens(written, ring_of(KEY_1, tmp_path))


BAD_KEYS = [
    ("", "no key found"),
    (" \n\t", "no key found"),
    ("short", "key 1 is not a valid Fernet key"),
    (KEY_1[:-1], "key 1 is not a valid Fernet key"),
    (KEY_1[:-1] + "!", "key 1 is not a valid Fernet key"),
    (KEY_1.replace("A", "+", 1), "key 1 is not a valid Fernet key"),
    (f"{KEY_1} broken-key", "key 2 is not a valid Fernet key"),
    (f"{KEY_1},{KEY_2}", "key 1 is not a valid Fernet key"),
    ("ключ", "key 1 is not a valid Fernet key"),
]


@pytest.mark.parametrize(("text", "reason"), BAD_KEYS)
@pytest.mark.parametrize("kind", ["ASM_CONFIG_KEY", "ASM_CONFIG_KEY_FILE", "config.key"])
def test_a_selected_source_is_refused_not_skipped(tmp_path, text, reason, kind):
    """A good default key lies next to it: falling through would hide the mistake."""
    default = tmp_path / "config.key"
    default.write_text(text if kind == "config.key" else KEY_1, encoding="utf-8")
    mounted = tmp_path / "mounted"
    mounted.write_text(text, encoding="utf-8")
    environ = {"ASM_CONFIG_KEY": {"ASM_CONFIG_KEY": text}, "ASM_CONFIG_KEY_FILE": {"ASM_CONFIG_KEY_FILE": str(mounted)}}
    with pytest.raises(KeySourceError) as caught:
        protection.read_key_ring(protection.select_key_source(environ.get(kind, {}), tmp_path))
    message = str(caught.value)
    assert message.startswith(f"{kind}: ") and reason in message
    assert KEY_1[:-1] not in message and "broken-key" not in message and "short" not in message
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_unreadable_sources_are_refused(tmp_path):
    for path, reason in [
        (str(tmp_path / "missing"), "the file does not exist"),
        (str(tmp_path), "the file cannot be read"),
        ("", "no key found"),
        ("  ", "no key found"),
    ]:
        with pytest.raises(KeySourceError, match=f"^ASM_CONFIG_KEY_FILE: {reason}"):
            protection.read_key_ring(protection.select_key_source({"ASM_CONFIG_KEY_FILE": path}, tmp_path))


def test_only_an_absent_default_file_means_no_key(tmp_path):
    source = protection.select_key_source({}, tmp_path)
    assert protection.read_key_ring(source) is None
    (tmp_path / "config.key").mkdir()
    with pytest.raises(KeySourceError, match="config.key: the file cannot be read"):
        protection.read_key_ring(source)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_a_dangling_default_symlink_is_an_error_and_is_never_written_through(tmp_path):
    target = tmp_path / "elsewhere"
    (tmp_path / "config.key").symlink_to(target)
    source = protection.select_key_source({}, tmp_path)
    for call in (protection.read_key_ring, protection.create_default_key):
        with pytest.raises(KeySourceError, match="the file does not exist"):
            call(source)
    assert not target.exists()


def test_the_default_key_is_created_once_and_reused(data_dir, caplog):
    source = protection.select_key_source({}, data_dir)
    ring = protection.create_default_key(source)
    path = data_dir / "config.key"
    text = path.read_text()
    assert opens(protection.grant_endpoint_exception(EMPTY, ring), protection.read_key_ring(source))
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    protection.create_default_key(source)  # an interrupted publication retries: the same key stays
    assert path.read_text() == text
    assert list(data_dir.iterdir()) == [path]
    warnings = [record.getMessage() for record in caplog.records]
    assert len(warnings) == 1 and str(path) in warnings[0] and "Back it up" in warnings[0]
    assert text.strip() not in caplog.text


def test_a_failed_creation_says_what_to_do_and_leaves_nothing(data_dir, monkeypatch):
    def full_disk(_descriptor):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(secret_files.os, "fsync", full_disk)
    with pytest.raises(KeySourceError, match="No space left on device.*ASM_CONFIG_KEY_FILE"):
        protection.create_default_key(protection.select_key_source({}, data_dir))
    assert list(data_dir.iterdir()) == []


def test_a_key_is_generated_only_for_a_first_protected_value(tmp_path):
    source = protection.select_key_source({}, tmp_path)
    protected = protected_by(KEY_1, tmp_path)
    for document, ring in [(protected, None), (protected, ring_of(KEY_2, tmp_path))]:
        with pytest.raises(DocumentError) as caught:
            protection.ring_for_new_values(document, ring, source)
        assert caught.value.code == "CONFIG_KEY_UNAVAILABLE"
    assert not (tmp_path / "config.key").exists()
    matching = ring_of(KEY_1, tmp_path)
    assert protection.ring_for_new_values(protected, matching, source) is matching
    assert protection.ring_for_new_values(EMPTY, matching, source) is matching
    assert not (tmp_path / "config.key").exists()
    assert protection.ring_for_new_values(EMPTY, None, source) is not None
    assert (tmp_path / "config.key").exists()


def test_a_configured_source_is_never_generated(data_dir):
    source = protection.select_key_source({"ASM_CONFIG_KEY_FILE": str(data_dir / "missing")}, data_dir)
    with pytest.raises(KeySourceError):
        protection.create_default_key(source)
    assert list(data_dir.iterdir()) == []


def test_a_precedence_mistake_is_recognized(tmp_path):
    document = protected_by(KEY_1, tmp_path)
    configured = protection.select_key_source({"ASM_CONFIG_KEY": KEY_2}, tmp_path)
    assert not protection.default_key_matches(document, configured), "there is no default file"
    default = tmp_path / "config.key"
    default.write_text(KEY_1)
    assert protection.default_key_matches(document, configured)
    assert not protection.default_key_matches(document, protection.select_key_source({}, tmp_path))
    for other in (KEY_2, "malformed"):
        default.write_text(other)
        assert not protection.default_key_matches(document, configured)


def test_keys_never_show_in_a_repr(tmp_path):
    source = protection.select_key_source({"ASM_CONFIG_KEY": KEY_1}, tmp_path)
    ring = protection.read_key_ring(source)
    assert KEY_1 not in repr(source)
    assert repr(ring) == "KeyRing()"
