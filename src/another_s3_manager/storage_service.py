"""Storage application service: the one entry point web routes and MCP tools use for S3 work.

Adapters (``main``, ``mcp_server``, ``reset_admin_password``) never import ``s3_client``
directly (import-linter contract ``adapters-use-storage-service``); they call the
operations listed in ``__all__``. Each operation is, for now, a thin facade over the
``s3_client`` function of the same name: same arguments, same return value, same
exceptions, and still synchronous, so the adapters keep their own thread offload
(``run_in_threadpool``).

Two details keep the facade thin:

- apart from that one, every call forwards ``*args``/``**kwargs`` untouched, so the callee sees exactly the
  call shape the adapter made (defaults are applied by ``s3_client``, never here);
- the ``s3_client`` function is looked up at call time, so patching
  ``another_s3_manager.s3_client.<name>`` still reaches every adapter.

A role with "No buckets" is answered here without S3 (``list_buckets_for_role``).

One rule lives here: no raw SDK error crosses this boundary. A botocore ``ClientError``,
``BotoCoreError`` or response parser error is translated once by
``errors.classify_boto_error`` into a typed ``S3OperationError``, so the web routes and the
MCP tools answer the same storage failure the same way, and never with raw response text.
Every other exception (``PermissionError``, ``FileNotFoundError``, ``ValueError``, Storage
rule errors) passes through unchanged.

The pure rules live in the ``storage`` package, which must stay free of boto3 and
``s3_client`` (``storage-package-pure``), so this service is a top-level module next to
the S3 client rather than a module inside ``storage/``. Rules move here, or into
``storage/``, in later PRs; this module only draws the boundary.
"""

from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from botocore.parsers import ResponseParserError

from another_s3_manager import access, config, s3_client
from another_s3_manager.errors import classify_boto_error

__all__ = [
    "clear_s3_clients_cache",
    "copy_object_for_role",
    "create_folder_for_role",
    "delete_object_for_role",
    "generate_presigned_url_for_role",
    "get_object_metadata_for_role",
    "head_object_for_role",
    "iter_object_for_role",
    "list_buckets_for_role",
    "list_objects_client_load_for_role",
    "list_objects_for_role",
    "list_objects_paginated_for_role",
    "list_objects_recursive_for_role",
    "move_object_for_role",
    "one_action",
    "put_object_for_role",
    "read_object_for_role",
    "read_object_range_for_role",
    "role_uses_temporary_credentials",
    "summarize_bucket_for_role",
    "upload_fileobj_for_role",
    "validate_bucket_access",
    "write_rule",
]


_RAW_SDK_ERRORS = (ClientError, BotoCoreError, ResponseParserError)


def _call(name: str, *args: Any, **kwargs: Any) -> Any:
    """Run ``s3_client.<name>`` (looked up now) and type any raw SDK error it raises."""
    try:
        return getattr(s3_client, name)(*args, **kwargs)
    except _RAW_SDK_ERRORS as error:
        raise classify_boto_error(error) from error


# --- Clients and roles ---


def one_action() -> AbstractContextManager[None]:
    """Several operations that answer one request: they must all reach the same storage, else ROLE_CHANGED."""
    return s3_client.one_action()


def write_rule(require: Callable[[dict[str, Any]], None]) -> AbstractContextManager[None]:
    """The caller's own rule for writing, asked with the current configuration before every write request."""
    return s3_client.write_rule(require)


def clear_s3_clients_cache(*args: Any, **kwargs: Any) -> None:
    """Drop every cached S3 client and boto3 credential (``s3_client.clear_s3_clients_cache``)."""
    return _call("clear_s3_clients_cache", *args, **kwargs)


def role_uses_temporary_credentials(*args: Any, **kwargs: Any) -> bool:
    """Whether a role signs with temporary STS credentials (``s3_client.role_uses_temporary_credentials``)."""
    return _call("role_uses_temporary_credentials", *args, **kwargs)


def validate_bucket_access(*args: Any, **kwargs: Any) -> None:
    """Check the role grant and the bucket allow-list (``s3_client._validate_bucket_access``)."""
    return _call("_validate_bucket_access", *args, **kwargs)


# --- Listing ---


def list_buckets_for_role(role: str | None, user_dict: dict[str, Any]) -> list:
    """Bucket names a role exposes to the user (``s3_client.list_buckets_for_role``).

    A role with "No buckets" answers an empty list without a client or a credentials probe. One
    that can't be used now is not that case: its bucket list may be a placeholder.
    """
    settings = config.load_config()
    role_config = next((item for item in settings.get("roles", []) if item.get("name") == role), None)
    if role_config is not None and access.allows_no_bucket(role_config) and role_config.get("type") != "unavailable":
        _call("validate_role_access", role, user_dict)
        return []
    return _call("list_buckets_for_role", role, user_dict)


def list_objects_for_role(*args: Any, **kwargs: Any) -> list:
    """One folder level, unpaged (``s3_client.list_objects_for_role``)."""
    return _call("list_objects_for_role", *args, **kwargs)


def list_objects_paginated_for_role(*args: Any, **kwargs: Any) -> dict:
    """One folder level, one page (``s3_client.list_objects_paginated_for_role``)."""
    return _call("list_objects_paginated_for_role", *args, **kwargs)


def list_objects_client_load_for_role(*args: Any, **kwargs: Any) -> dict:
    """One folder level up to the client-load cap (``s3_client.list_objects_client_load_for_role``)."""
    return _call("list_objects_client_load_for_role", *args, **kwargs)


def list_objects_recursive_for_role(*args: Any, **kwargs: Any) -> dict:
    """Every key under a prefix, one page (``s3_client.list_objects_recursive_for_role``)."""
    return _call("list_objects_recursive_for_role", *args, **kwargs)


def summarize_bucket_for_role(*args: Any, **kwargs: Any) -> dict:
    """Bounded bucket or prefix summary (``s3_client.summarize_bucket_for_role``)."""
    return _call("summarize_bucket_for_role", *args, **kwargs)


# --- Objects ---


def head_object_for_role(*args: Any, **kwargs: Any) -> int:
    """Object size in bytes (``s3_client.head_object_for_role``)."""
    return _call("head_object_for_role", *args, **kwargs)


def get_object_metadata_for_role(*args: Any, **kwargs: Any) -> dict:
    """Object metadata via HEAD (``s3_client.get_object_metadata_for_role``)."""
    return _call("get_object_metadata_for_role", *args, **kwargs)


def read_object_for_role(*args: Any, **kwargs: Any) -> bytes:
    """Object body; with ``max_bytes`` the read itself is capped (``s3_client.read_object_for_role``)."""
    return _call("read_object_for_role", *args, **kwargs)


def read_object_range_for_role(*args: Any, **kwargs: Any) -> bytes:
    """A byte range of an object (``s3_client.read_object_range_for_role``)."""
    return _call("read_object_range_for_role", *args, **kwargs)


def iter_object_for_role(*args: Any, **kwargs: Any) -> tuple:
    """Object metadata plus a streaming body iterator (``s3_client.iter_object_for_role``)."""
    return _call("iter_object_for_role", *args, **kwargs)


def put_object_for_role(*args: Any, **kwargs: Any) -> None:
    """Upload a bytes body (``s3_client.put_object_for_role``)."""
    return _call("put_object_for_role", *args, **kwargs)


def upload_fileobj_for_role(*args: Any, **kwargs: Any) -> None:
    """Upload a file object with managed multipart (``s3_client.upload_fileobj_for_role``)."""
    return _call("upload_fileobj_for_role", *args, **kwargs)


def copy_object_for_role(*args: Any, **kwargs: Any) -> None:
    """Copy one object (``s3_client.copy_object_for_role``)."""
    return _call("copy_object_for_role", *args, **kwargs)


def move_object_for_role(*args: Any, **kwargs: Any) -> dict:
    """Move one object: copy, then delete the source (``s3_client.move_object_for_role``)."""
    return _call("move_object_for_role", *args, **kwargs)


def delete_object_for_role(*args: Any, **kwargs: Any) -> dict:
    """Delete one object or a folder recursively (``s3_client.delete_object_for_role``)."""
    return _call("delete_object_for_role", *args, **kwargs)


def generate_presigned_url_for_role(*args: Any, **kwargs: Any) -> str:
    """Presigned GET URL for one object (``s3_client.generate_presigned_url_for_role``)."""
    return _call("generate_presigned_url_for_role", *args, **kwargs)


# --- Folders ---


def create_folder_for_role(*args: Any, **kwargs: Any) -> dict:
    """Create a folder marker when neither the file nor the folder exists (``s3_client.create_folder_for_role``)."""
    return _call("create_folder_for_role", *args, **kwargs)
