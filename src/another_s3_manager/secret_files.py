"""Creating a generated secret file: exclusive, private (0600) and durable.

Shared by the JWT signing key (Access) and the configuration key (Configuration). The caller
owns the value, its validation and every message; a value never reaches a log or an error here.
"""

import errno
import os
import secrets
from pathlib import Path

# A directory fsync with one of these errors is unsupported there (some network filesystems), not failed.
_DIRECTORY_SYNC_UNSUPPORTED = frozenset({errno.EINVAL, errno.ENOTSUP, errno.EBADF, errno.EACCES, errno.EPERM})


def create_secret_file(path: Path, value: str) -> bool:
    """Publish `value` atomically as a new file: the final name never holds a partial secret.

    The value is written and fsynced to a private temp file (O_EXCL, 0600) in the same
    directory, then hard-linked to the final name, which fails if another process already
    published its complete file. An existing name, a symlink included, is never followed or
    replaced: the answer is False. Raises OSError when the file can't be created.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / f".{path.name}-{secrets.token_hex(8)}.tmp"
    try:
        _write_exclusive(temporary, value)
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False  # another process won the race; its complete file is the one to use
        except OSError:
            # Hard links unsupported (some network or FAT filesystems).
            if not _publish_without_link(temporary, path, value):
                return False
    finally:
        temporary.unlink(missing_ok=True)
    _sync_directory(path.parent)
    return True


def _write_exclusive(path: Path, value: str) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        # This call created the file: a failed write (a full disk) must not leave a short secret.
        path.unlink(missing_ok=True)
        raise


def _publish_without_link(temporary: Path, path: Path, value: str) -> bool:
    """Exclusive fallback without hard links. False when the final name already exists."""
    try:
        if os.name == "nt":
            os.rename(temporary, path)  # atomic, and refuses an existing target on Windows
        else:
            # No exclusive rename in the standard library: create exclusively and write; a
            # crash here leaves a short file that the reader refuses.
            _write_exclusive(path, value)
    except FileExistsError:
        return False
    return True


def _sync_directory(directory: Path) -> None:
    """Make the new name survive a power loss: data encrypted under it may be committed next."""
    if os.name == "nt":
        return  # a directory can't be opened for fsync there
    try:
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        if error.errno not in _DIRECTORY_SYNC_UNSUPPORTED:
            raise
