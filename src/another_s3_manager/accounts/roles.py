"""Pure validation of storage role settings."""

import re

from another_s3_manager.accounts.endpoints import endpoint_origin
from another_s3_manager.utils import is_valid_new_role_name, sanitize_bucket_name


def validate_allowed_buckets(value: object) -> list[str] | None:
    """Return canonical names in order. `access.bucket_is_allowed` says what null and an empty list mean."""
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


def require_connection_fields(role: dict) -> None:
    """The fields the S3 client can't be built without (ValueError). The client calls this itself.

    Looser than `validate_role_definition`, which a save must pass: a stored role that the client
    can use stays usable.
    """
    role_type = role.get("type")
    if role_type == "default":
        return
    if role_type == "profile":
        if not role.get("profile_name"):
            raise ValueError("profile_name is required for profile type")
        return
    if role_type == "assume_role":
        if not role.get("role_arn"):
            raise ValueError("role_arn is required for assume_role type")
        return
    if role_type not in ("credentials", "s3_compatible"):
        raise ValueError(f"Unknown role type: {role_type}")

    key_id, secret = role.get("access_key_id"), role.get("secret_access_key")
    if not key_id or not secret:
        raise ValueError(f"access_key_id and secret_access_key are required for {role_type} type")
    if role_type == "credentials":
        if not key_id.strip() or not secret.strip():
            raise ValueError("access_key_id and secret_access_key cannot be empty after trimming")
        return
    endpoint_url = role.get("endpoint_url")
    if not endpoint_url:
        raise ValueError("endpoint_url is required for s3_compatible type")
    if not key_id.strip() or not secret.strip() or not endpoint_url.strip():
        raise ValueError("access_key_id, secret_access_key, and endpoint_url cannot be empty after trimming")


# The fields each type's client reads as text; a non-text value there breaks the build.
_TEXT_FIELDS = {
    "default": ("region",),
    "profile": ("profile_name",),
    "assume_role": ("role_arn", "region"),
    "credentials": ("access_key_id", "secret_access_key", "region"),
    "s3_compatible": ("access_key_id", "secret_access_key", "endpoint_url", "region"),
}


def role_definition_problem(role: dict) -> str | None:
    """Why no S3 client can be built from a stored role, or None. Never changes the role.

    Only what ASM itself requires: the SDK's own checks (region syntax, a profile that exists)
    and the deployment's endpoint policy still apply when the role is used.
    """
    role_type = role.get("type")
    for field in _TEXT_FIELDS.get(role_type, ()) if isinstance(role_type, str) else ():
        if role.get(field) and not isinstance(role[field], str):
            return f"{field} must be a string"
    try:
        require_connection_fields(role)
    except ValueError as error:
        return str(error)
    endpoint_url = role.get("endpoint_url")
    if endpoint_url:
        try:
            endpoint_origin(endpoint_url.strip() if role_type == "s3_compatible" else endpoint_url)
        except ValueError:
            return "endpoint_url must be an http:// or https:// URL with a plain host name or IP address"
    return None
