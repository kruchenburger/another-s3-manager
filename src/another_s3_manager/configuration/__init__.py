"""Public API of the Configuration context: loading, updating and publishing the configuration.

`config.py` is the facade other modules call; it supplies the state and the setting
resolvers (`ConfigurationFile`).
"""

from another_s3_manager.configuration.document import (
    DEFAULT_ROLE_PLACEHOLDER,
    MAX_INTERCHANGE_BYTES,
    ROLE_SECRET_FIELDS,
    SSE_ROLE_EDITABLE_FIELDS,
    ConfigConflict,
    ConfigInvalid,
    ConfigUnavailable,
    ConfigUpdate,
    ConfigUpdateError,
    DocumentError,
    StoredNameInvalid,
    env_role_unchanged,
    merge_role_security_fields,
    merge_update,
    parse_json,
    prepare_update,
    role_name_changes,
)
from another_s3_manager.configuration.protection import select_key_source
from another_s3_manager.configuration.service import (
    ConfigurationFile,
    DatabaseConfiguration,
    GrantPruningError,
    Publication,
    Snapshot,
    file_document,
    load,
    operation,
    publish_update,
    redacted_export,
    save_file,
    security_snapshot,
)

__all__ = [
    "DEFAULT_ROLE_PLACEHOLDER",
    "MAX_INTERCHANGE_BYTES",
    "ROLE_SECRET_FIELDS",
    "SSE_ROLE_EDITABLE_FIELDS",
    "ConfigConflict",
    "ConfigInvalid",
    "ConfigUnavailable",
    "ConfigUpdate",
    "ConfigUpdateError",
    "ConfigurationFile",
    "DatabaseConfiguration",
    "DocumentError",
    "GrantPruningError",
    "Publication",
    "Snapshot",
    "StoredNameInvalid",
    "env_role_unchanged",
    "file_document",
    "load",
    "merge_role_security_fields",
    "merge_update",
    "operation",
    "parse_json",
    "prepare_update",
    "publish_update",
    "redacted_export",
    "role_name_changes",
    "save_file",
    "security_snapshot",
    "select_key_source",
]
