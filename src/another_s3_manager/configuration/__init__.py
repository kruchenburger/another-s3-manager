"""Public API of the Configuration context: loading, updating and publishing the configuration.

`config.py` is the facade other modules call; it supplies the state and the setting
resolvers (`ConfigurationFile`).
"""

from another_s3_manager.configuration.document import (
    DEFAULT_ROLE_PLACEHOLDER,
    ROLE_SECRET_FIELDS,
    SSE_ROLE_EDITABLE_FIELDS,
    ConfigInvalid,
    ConfigUpdate,
    ConfigUpdateError,
    StoredNameInvalid,
    env_role_unchanged,
    merge_role_security_fields,
    merge_update,
    prepare_update,
    role_name_changes,
)
from another_s3_manager.configuration.service import (
    ConfigurationFile,
    GrantPruningError,
    file_document,
    load_file,
    publish_update,
    save_file,
    security_snapshot,
)

__all__ = [
    "DEFAULT_ROLE_PLACEHOLDER",
    "ROLE_SECRET_FIELDS",
    "SSE_ROLE_EDITABLE_FIELDS",
    "ConfigInvalid",
    "ConfigUpdate",
    "ConfigUpdateError",
    "ConfigurationFile",
    "GrantPruningError",
    "StoredNameInvalid",
    "env_role_unchanged",
    "file_document",
    "load_file",
    "merge_role_security_fields",
    "merge_update",
    "prepare_update",
    "publish_update",
    "role_name_changes",
    "save_file",
    "security_snapshot",
]
