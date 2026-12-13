"""Pure validation of storage role settings."""

import re

from another_s3_manager.utils import is_valid_new_role_name, sanitize_bucket_name


def validate_allowed_buckets(value: object) -> list[str] | None:
    """Return canonical names in order. Both null and an empty list leave the role unrestricted."""
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("allowed_buckets must be a list of bucket names or null")

    names = []
    seen = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValueError(f"allowed_buckets[{index}] must be a string")
        try:
            name = sanitize_bucket_name(item)
        except ValueError as error:
            raise ValueError(f"allowed_buckets[{index}]: {error}") from None
        if name in seen:
            raise ValueError(f"allowed_buckets[{index}] duplicates an earlier bucket name")
        seen.add(name)
        names.append(name)
    return names


def validate_role_names(roles: list[dict], old_names: set[str]) -> set[str]:
    """Only newly introduced names must satisfy the naming and uniqueness rules."""
    names = set()
    for role in roles:
        name = role.get("name")
        if not isinstance(name, str):
            raise ValueError(f"Invalid role name: {name!r}")
        if name not in old_names:
            if "\0" in name:
                raise ValueError("Role name must not contain a NUL character.")
            if len(name) > 255:
                raise ValueError(f"Role name must be at most 255 characters: '{name[:40]}…'")
            if not is_valid_new_role_name(name):
                raise ValueError(f"Invalid role name: {name!r}")
            if name in names:
                raise ValueError(f"Duplicate role name: {name!r}")
        names.add(name)
    return names


def validate_role_definition(role: dict) -> None:
    """Check a file role and trim its connection fields on the private update copy."""
    if "name" not in role or "type" not in role:
        raise ValueError("Role must have 'name' and 'type'")

    role_type = role["type"]
    if role_type == "assume_role" and "role_arn" not in role:
        raise ValueError("assume_role type requires 'role_arn'")
    if role_type == "profile" and "profile_name" not in role:
        raise ValueError("profile type requires 'profile_name'")
    if role_type not in ("credentials", "s3_compatible"):
        return

    if "access_key_id" not in role:
        raise ValueError(f"{role_type} type requires 'access_key_id'")
    if role_type == "s3_compatible" and "endpoint_url" not in role:
        raise ValueError("s3_compatible type requires 'endpoint_url'")

    access_key_id = role["access_key_id"].strip()
    if not access_key_id:
        raise ValueError("access_key_id cannot be empty")
    if role_type == "credentials":
        if not re.match(r"^AKIA[0-9A-Z]{16}$", access_key_id):
            raise ValueError(
                "Invalid access_key_id format. AWS access keys should start with AKIA and be 20 characters long"
            )
    else:
        endpoint_url = role["endpoint_url"].strip()
        if not endpoint_url:
            raise ValueError("endpoint_url cannot be empty")
        role["endpoint_url"] = endpoint_url
    role["access_key_id"] = access_key_id
