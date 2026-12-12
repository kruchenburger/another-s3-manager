"""Storage context public API: the only import surface outside this package.

Pure rules over values the caller already resolved: the package imports no config, Access,
S3 client or framework (enforced by import-linter).
"""

from another_s3_manager.storage.errors import InvalidPath
from another_s3_manager.storage.paths import (
    PathMode,
    check_folder_path,
    delete_target,
    destination_key,
    exact_key,
    folder_path,
    folder_prefix,
    is_same_or_descendant,
    new_folder_path,
    new_name,
    object_key,
    reject_dot_dot,
    search_prefix,
)

__all__ = [
    "InvalidPath",
    "PathMode",
    "check_folder_path",
    "delete_target",
    "destination_key",
    "exact_key",
    "folder_path",
    "folder_prefix",
    "is_same_or_descendant",
    "new_folder_path",
    "new_name",
    "object_key",
    "reject_dot_dot",
    "search_prefix",
]
