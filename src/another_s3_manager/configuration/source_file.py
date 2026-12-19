"""The configuration file on disk: a stable read, what this process may do with it, and its retirement.

Files only: nothing here knows the authority, the database or the settings a file holds, except
whether a left-over file still holds a credential. The file is never opened for writing.
"""

import glob
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from another_s3_manager.configuration import document

# The name operators already see for configuration messages.
logger = logging.getLogger("another_s3_manager.config")

_READ_ATTEMPTS = 3
_BACKUP_SUFFIX = ".migrated.bak"
PLAINTEXT_LEFT = (
    "The imported configuration backup contains plaintext credentials. Secure or remove it after verifying the upgrade."
)


def file_identity(status: os.stat_result) -> tuple[int, int, int, int]:
    return status.st_dev, status.st_ino, status.st_mtime_ns, status.st_size


def os_problem(error: OSError) -> str:
    return error.strerror or type(error).__name__


def read_operator_file(path: Path, *, max_bytes: int = document.MAX_INTERCHANGE_BYTES) -> bytes:
    """One stable version of a file that may be replaced meanwhile (an editor, a mounted ConfigMap).

    Reads one byte past the limit, so that `document.parse_json` refuses a larger file. Raises
    OSError when the file can't be read.
    """
    for _ in range(_READ_ATTEMPTS):
        with open(path, "rb") as stream:
            before = os.fstat(stream.fileno())
            content = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        if file_identity(before) == file_identity(after) == file_identity(os.stat(path)):
            return content
    raise document.OperatorRefusal(
        "CONFIG_UNAVAILABLE",
        "The configuration source changed while it was being read. Try again after the update completes.",
    )


@dataclass(frozen=True)
class SourceFile:
    """What this process can do with the configured file. An unreadable file is never a read-only one."""

    path: Path
    state: Literal["missing", "unreadable", "read-only", "writable"]
    problem: str = ""


def inspect(path: Path) -> SourceFile:
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return SourceFile(path, "missing")
    except OSError as error:
        return SourceFile(path, "unreadable", os_problem(error))
    try:
        # A directory and a dangling link fail here.
        with open(path, "rb") as stream:
            stream.read(1)
    except OSError as error:
        return SourceFile(path, "unreadable", os_problem(error))
    return SourceFile(path, "writable" if os.access(path, os.W_OK) else "read-only")


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def retire(path: Path, sha256: str) -> Literal["retired", "retained"]:
    """Rename the imported file so that nobody edits it any more. Only that exact content is touched.

    Nothing to rename means it is already done: an earlier attempt renamed the file before its
    result was recorded, or somebody replaced it, and a replacement isn't the imported file.
    """
    source = inspect(path)
    if source.state == "missing":
        return "retired"
    if source.state != "writable" or path.is_symlink():
        return "retained"
    try:
        if digest(read_operator_file(path)) != sha256:
            return "retired"
        backup = _reserve_backup(path)
    except (OSError, document.OperatorRefusal):
        return "retained"
    try:
        # Before the rename: the backup holds plaintext credentials from its first moment.
        path.chmod(0o600)
    except OSError as error:
        logger.warning("The permissions of %s could not be restricted (%s)", path, os_problem(error))
    try:
        os.replace(path, backup)
    except OSError as error:
        # For example a file that is mounted on its own.
        logger.warning("%s could not be renamed (%s)", path, os_problem(error))
        _remove_placeholder(backup)
        return "retained"
    if not _has_digest(backup, sha256):
        _put_back(path, backup)
        return "retained"
    logger.info("The imported configuration file %s is now %s", path.name, backup.name)
    return "retired"


def _remove_placeholder(backup: Path) -> None:
    try:
        backup.unlink(missing_ok=True)
    except OSError as error:
        logger.warning("The empty file %s could not be removed (%s)", backup, os_problem(error))


def _has_digest(path: Path, sha256: str) -> bool:
    try:
        return digest(read_operator_file(path)) == sha256
    except (OSError, document.OperatorRefusal):
        return False


def _put_back(path: Path, backup: Path) -> None:
    """The file was replaced just before the rename, so somebody else's file was moved."""
    try:
        os.link(backup, path)  # unlike a rename it never replaces what is there by now
        backup.unlink()
    except OSError as error:
        logger.warning(
            "%s was replaced while it was being retired. The replacement is now %s and could not be moved back (%s)",
            path,
            backup,
            os_problem(error),
        )
    else:
        logger.warning("%s was replaced while it was being retired. The replacement was left in place", path)


def _reserve_backup(path: Path) -> Path:
    """A new empty private file under the first free backup name. No older backup is ever replaced."""
    number = 1
    while True:
        backup = path.with_name(path.name + _BACKUP_SUFFIX + (f".{number}" if number > 1 else ""))
        try:
            os.close(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            return backup
        except FileExistsError:
            number += 1


def plaintext_leftovers(path: Path) -> tuple[Path, ...]:
    """The configured file and its backups that still hold a storage credential in plain text."""
    backups = sorted(path.parent.glob(glob.escape(path.name + _BACKUP_SUFFIX) + "*"))
    return tuple(file for file in (path, *backups) if _holds_secrets(file))


def _holds_secrets(path: Path) -> bool:
    try:
        settings = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return False
    roles = settings.get("roles") if isinstance(settings, dict) else None
    return any(
        isinstance(role, dict) and any(role.get(field) for field in document.ROLE_SECRET_FIELDS)
        for role in (roles if isinstance(roles, list) else [])
    )
