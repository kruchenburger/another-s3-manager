"""Storage context public API: the only import surface outside this package.

Pure rules over values the caller already resolved: the package imports no config, Access,
S3 client, constants or framework (enforced by import-linter).
"""

from another_s3_manager.storage.encryption import (
    NO_ENCRYPTION,
    SSE_C_KEY_BYTES,
    SSE_MODES,
    SSE_OPERATIONS,
    Encryption,
    EncryptionMode,
    InvalidEncryption,
    PresignUnavailable,
    encryption_from_role,
    presign_allowed,
    require_presign_allowed,
    sse_request_params,
)
from another_s3_manager.storage.errors import InvalidPath, PresignedTtlOutOfRange, UploadTooLarge
from another_s3_manager.storage.limits import (
    PRESIGNED_URL_MIN_TTL,
    check_upload_size,
    clamp_presigned_ttl,
    grant_presigned_ttl,
)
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
    "Encryption",
    "EncryptionMode",
    "InvalidEncryption",
    "InvalidPath",
    "NO_ENCRYPTION",
    "PresignUnavailable",
    "SSE_C_KEY_BYTES",
    "SSE_MODES",
    "SSE_OPERATIONS",
    "encryption_from_role",
    "presign_allowed",
    "require_presign_allowed",
    "sse_request_params",
    "PRESIGNED_URL_MIN_TTL",
    "PathMode",
    "PresignedTtlOutOfRange",
    "UploadTooLarge",
    "check_folder_path",
    "check_upload_size",
    "clamp_presigned_ttl",
    "delete_target",
    "destination_key",
    "exact_key",
    "folder_path",
    "folder_prefix",
    "grant_presigned_ttl",
    "is_same_or_descendant",
    "new_folder_path",
    "new_name",
    "object_key",
    "reject_dot_dot",
    "search_prefix",
]
