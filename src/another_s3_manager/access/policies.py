"""Access decisions over supplied configuration; no adapter dependencies."""

import os
from collections.abc import Collection

# MCP read caps in bytes. Mirrors the CHECK constraint on api_tokens.max_read_bytes (1..10 MiB);
# models.py keeps its own literal because persistence must not import Access.
MAX_READ_BYTES_CEILING = 10 * 1024 * 1024
DEFAULT_TOKEN_READ_BYTES = 1024 * 1024


def effective_read_cap(token_max_read_bytes: int, global_cap) -> int:
    """The bytes an MCP read may return: the token's cap, never above the instance-wide cap."""
    return min(token_max_read_bytes, global_cap)


def read_cap_in_range(value: int) -> bool:
    """A per-token or instance-wide read cap must be 1..MAX_READ_BYTES_CEILING."""
    return 1 <= value <= MAX_READ_BYTES_CEILING


def effective_allowed_roles(stored: list[str], config_role_names: Collection[str]) -> list[str]:
    """Return stored grants that still exist in configuration, preserving order."""
    # This protects new application-authorized operations, not already issued
    # presigned URLs (valid until expiry). An in-flight request authenticated
    # before a same-name delete/recreate is not guaranteed to be rechecked.
    # External restoration of a name can revive grants: identities have no generations.
    names = set(config_role_names)
    return [name for name in stored if name in names]


def granted_roles(user: dict, config: dict) -> list[str]:
    names = [role["name"] for role in config.get("roles", []) if role.get("name")]
    if user.get("is_admin", False):
        return names
    return effective_allowed_roles(user.get("allowed_roles", []), set(names))


def role_is_granted(role: str, user: dict, config: dict) -> bool:
    return bool(user.get("is_admin", False)) or role in granted_roles(user, config)


def bucket_is_allowed(role_config: dict, bucket: str) -> bool:
    """The one rule of `allowed_buckets`: missing or null is every bucket, a list is its members only.

    So an empty list allows none. In a 1.x file (no `schema_version`) an empty list means every bucket;
    reading the file turns it into null.
    """
    allowed = role_config.get("allowed_buckets")
    return allows_every_bucket(role_config) or (isinstance(allowed, list) and bucket in allowed)


def allows_every_bucket(role_config: dict) -> bool:
    """Only such a role may be told the names of all buckets in its storage."""
    return role_config.get("allowed_buckets") is None


def allows_no_bucket(role_config: dict) -> bool:
    """A role with "No buckets": it keeps its grants but reaches nothing."""
    return role_config.get("allowed_buckets") == []


def deletion_disabled(config: dict) -> bool:
    if os.getenv("DISABLE_DELETION", "").lower() == "true":
        return True
    return bool(config.get("disable_deletion", False))


def deletion_allowed(config: dict, role_name: str | None) -> bool:
    if deletion_disabled(config):
        return False
    if role_name is None:
        return True
    role = next((r for r in config.get("roles", []) if r.get("name") == role_name), None)
    return role is not None and role.get("allow_delete", True) is True


def write_denial(token_is_read_only: bool, tool_name: str, config: dict) -> str | None:
    if config.get("mcp_disable_writes", False):
        return "writes_disabled"
    if token_is_read_only:
        return "read_only_token"
    if tool_name == "delete_file" and not deletion_allowed(config, None):
        return "deletion_disabled"
    return None


PERSONAL_TOKEN_POLICIES = ("all", "admins", "off")


def personal_tokens_policy(config: dict) -> str:
    """`mcp_oauth.personal_tokens` (all, admins, off; default all), read even when MCP OAuth is off.

    Raises ValueError for a malformed value, so a bad configuration is the invalid-config path.
    """
    section = config.get("mcp_oauth", {})
    if type(section) is not dict:
        raise ValueError("mcp_oauth must be an object")
    policy = section.get("personal_tokens", "all")
    if policy not in PERSONAL_TOKEN_POLICIES:
        raise ValueError("mcp_oauth.personal_tokens must be all, admins or off")
    return policy
