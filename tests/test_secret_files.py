"""Generated secret files: exclusive, complete or absent. JWT key behaviour stays in test_auth.py."""

import errno
import os

import pytest

from another_s3_manager import secret_files


def no_links(_source, _target):
    raise OSError(errno.EPERM, "Operation not permitted")


@pytest.mark.parametrize("links", [True, False])
def test_an_existing_file_is_never_replaced(tmp_path, monkeypatch, links):
    if not links:
        monkeypatch.setattr(secret_files.os, "link", no_links)
    path = tmp_path / "new-directory" / "key"
    assert secret_files.create_secret_file(path, "first") is True
    assert secret_files.create_secret_file(path, "second") is False
    assert path.read_text() == "first"
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
@pytest.mark.parametrize("links", [True, False])
def test_a_symlink_at_the_final_name_is_not_followed(tmp_path, monkeypatch, links):
    if not links:
        monkeypatch.setattr(secret_files.os, "link", no_links)
    target = tmp_path / "target"
    path = tmp_path / "key"
    path.symlink_to(target)
    assert secret_files.create_secret_file(path, "value") is False
    assert not target.exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows publishes with an atomic rename")
def test_a_full_disk_in_the_fallback_leaves_no_short_file(tmp_path, monkeypatch):
    monkeypatch.setattr(secret_files.os, "link", no_links)
    real_fsync = os.fsync
    calls = []

    def second_write_fails(descriptor):
        calls.append(descriptor)
        if len(calls) == 2:
            raise OSError(errno.ENOSPC, "No space left on device")
        real_fsync(descriptor)

    monkeypatch.setattr(secret_files.os, "fsync", second_write_fails)
    with pytest.raises(OSError, match="No space left"):
        secret_files.create_secret_file(tmp_path / "new" / "key", "value")
    assert list((tmp_path / "new").iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="a directory can't be synced on Windows")
@pytest.mark.parametrize(("code", "fatal"), [(errno.EINVAL, False), (errno.EIO, True)])
def test_the_directory_is_synced_where_it_can_be(tmp_path, monkeypatch, code, fatal):
    real_fsync = os.fsync
    calls = []

    def directory_sync_fails(descriptor):
        calls.append(descriptor)
        if len(calls) == 2:
            raise OSError(code, "sync failed")
        real_fsync(descriptor)

    monkeypatch.setattr(secret_files.os, "fsync", directory_sync_fails)
    path = tmp_path / "key"
    if fatal:
        with pytest.raises(OSError, match="sync failed"):
            secret_files.create_secret_file(path, "value")
    else:
        assert secret_files.create_secret_file(path, "value") is True
    assert len(calls) == 2
    assert path.read_text() == "value"
