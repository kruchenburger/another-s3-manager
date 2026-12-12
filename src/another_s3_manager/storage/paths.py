"""Path and prefix rules of the Storage context (pure: no config, no S3, no framework).

Two families live here:

- object keys and folder paths supplied by callers (``object_key``/``folder_path``/``delete_target``):
  surrounding whitespace and trailing ``/`` are stripped; a leading ``/``, a ``..`` path segment,
  control characters and keys over 1024 UTF-8 bytes are refused. Web routes and MCP tools both use
  ``mode="strict"``; ``lenient`` (byte-exact) remains only as an explicit opt-out;
- exact rules (``exact_key``, ``new_name``, ``destination_key`` ...) used by moves and folders:
  keys stay byte-exact and are only rejected, never normalized.
"""

import re
from typing import Literal

from another_s3_manager.storage.errors import InvalidPath

PathMode = Literal["strict", "lenient"]

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_MAX_KEY_BYTES = 1024
_MAX_NAME_LENGTH = 255


def _has_dot_dot_segment(value: str) -> bool:
    """The one ``..`` rule: only a whole path segment is traversal; ``a..b.txt`` is an ordinary name."""
    return ".." in value.split("/")


def object_key(raw: str, *, mode: PathMode, allow_folder_key: bool = True) -> str:
    """Validate and normalize an exact object key supplied by a caller.

    ``allow_folder_key=False`` (MCP object tools) refuses a key ending in ``/`` with
    ``FOLDER_KEY`` instead of stripping it, so ``"folder/"`` can never address an
    object named ``folder``. Web routes keep the default (the slash is stripped).
    """
    if mode == "lenient":
        return raw
    if not raw:
        return ""

    # Strip surrounding whitespace BEFORE the traversal check so " /etc/passwd"
    # (leading space + slash) doesn't bypass the startswith("/") guard.
    path = raw.strip()

    # Check for traversal BEFORE stripping slashes so a leading "/" is caught
    # rather than silently removed. ".." is refused only as a whole path segment:
    # "a..b.txt" is an ordinary key name.
    if path.startswith("/") or _has_dot_dot_segment(path):
        raise InvalidPath("PATH_TRAVERSAL", "Invalid path: path traversal not allowed")
    if not allow_folder_key and path.endswith("/"):
        raise InvalidPath("FOLDER_KEY", 'Invalid path: a key ending in "/" is a folder, not an object')

    # Strip trailing slashes (a leading "/" was already rejected above).
    path = path.strip("/")

    # Block only what's actually dangerous in an S3 key: ASCII control chars and DEL.
    # S3 keys legitimately contain ":", "#", "?", "&", "=", "+", "%", spaces, unicode, emoji.
    if _CONTROL_CHARS.search(path):
        raise InvalidPath("PATH_INVALID_CHARS", "Invalid path: contains invalid characters")
    try:
        length = len(path.encode("utf-8"))
    except UnicodeError:
        raise InvalidPath("PATH_INVALID_CHARS", "Invalid path: contains invalid characters") from None
    if length > _MAX_KEY_BYTES:
        raise InvalidPath("KEY_TOO_LONG", f"Invalid path: key is longer than {_MAX_KEY_BYTES} bytes")

    return path


def folder_path(raw: str, *, mode: PathMode) -> str:
    """Normalized folder path WITHOUT a trailing slash; ``""`` is the bucket root."""
    if mode == "lenient":
        return raw.strip("/")
    return object_key(raw, mode="strict")


def folder_prefix(path: str) -> str:
    """The single trailing-slash rule: listing prefix for a normalized folder path."""
    return path + "/" if path else ""


def delete_target(raw: str, *, mode: PathMode) -> str:
    """Key or folder prefix (trailing ``/``) to delete."""
    if mode == "lenient":
        return raw
    # Capture the directory signal from the RAW value: object_key strips every
    # trailing "/" (and surrounding whitespace), so "folder/" would otherwise
    # degrade to a single-object delete of "folder". The "/" must be the very last
    # character: "a/ " or "logs/\n" is never a recursive folder delete.
    wants_dir = isinstance(raw, str) and raw.endswith("/")
    path = object_key(raw, mode="strict")
    if not path:
        raise InvalidPath("ROOT_PATH", "Cannot delete root path")
    if wants_dir and not path.endswith("/"):
        path += "/"
    return path


def search_prefix(raw: str | None) -> str:
    """A server-side name search prefix (a LITERAL S3 key-name prefix).

    Not a filesystem path: ``..`` and ``/`` are legal literal bytes and pass through. Only
    surrounding whitespace is stripped and control characters are rejected. Returns ``""`` for
    a missing, non-string or blank value (callers treat that as "no search").
    """
    if not isinstance(raw, str) or not raw:
        return ""
    term = raw.strip()
    if not term:
        return ""
    if _CONTROL_CHARS.search(term):
        raise InvalidPath("SEARCH_INVALID_CHARS", "Invalid search: control characters not allowed")
    return term


def exact_key(key: str, *, allow_root: bool = False) -> str:
    """Keep keys byte-exact; only reject unsupported keys, never normalize."""
    if not key and allow_root:
        return key
    if not key or key.startswith("/") or _has_dot_dot_segment(key) or _CONTROL_CHARS.search(key):
        raise InvalidPath("INVALID_KEY")
    try:
        length = len(key.encode("utf-8"))
    except UnicodeError:
        raise InvalidPath("INVALID_KEY") from None
    if length > _MAX_KEY_BYTES:
        raise InvalidPath("KEY_TOO_LONG")
    return key


def new_name(name: str) -> str:
    """Validate a newly chosen name without changing existing S3 keys."""
    reject_dot_dot(name)
    if (
        not name
        or len(name) > _MAX_NAME_LENGTH
        or name != name.strip()
        or "/" in name
        or name in {".", ".."}
        or _CONTROL_CHARS.search(name)
    ):
        raise InvalidPath("INVALID_NAME")
    return name


def reject_dot_dot(value: str) -> None:
    """A ``..`` segment in a new name, folder path or destination is refused with its own code.

    A name equal to ``..`` is such a segment; ``..`` inside a name (``report..csv``) is allowed.
    """
    if _has_dot_dot_segment(value):
        raise InvalidPath("NAME_DOT_DOT")


def is_same_or_descendant(candidate: str, parent: str) -> bool:
    """Compare folder boundaries, not arbitrary string prefixes."""
    return candidate == parent or candidate.startswith(parent + "/")


def destination_key(destination: str, path: str, kind: str, new_name: str | None = None) -> str:
    """Destination key of a moved item (``/`` appended for folders)."""
    reject_dot_dot(destination)
    exact_key(destination, allow_root=True)
    exact_key(path)
    name = _new_name(new_name) if new_name is not None else path.rsplit("/", 1)[-1]
    key = folder_prefix(destination) + name + ("/" if kind == "folder" else "")
    return exact_key(key)


_new_name = new_name


def check_folder_path(path: str) -> str:
    """An existing-or-new folder path: exact key, valid last segment, valid marker key."""
    exact_key(path)
    new_name(path.rsplit("/", 1)[-1])
    exact_key(path + "/")
    return path


def new_folder_path(path: str) -> str:
    """A folder path requested by a user: a ``..`` segment is refused first, then ``check_folder_path``."""
    reject_dot_dot(path)
    return check_folder_path(path)
