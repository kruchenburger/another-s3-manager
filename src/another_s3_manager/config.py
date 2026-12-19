"""
Configuration facade: the cached `config.json`, and every setting resolver.

Loading, saving, publication and the update rules live in `configuration/`. This module
owns the file path, the published cache and its lock, the resolvers of limits, TTLs,
encryption and the base path, and keeps the names its callers use.
"""

import json
import logging
import os
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from another_s3_manager import access, accounts, configuration, storage
from another_s3_manager.constants import (
    CONFIG_FILE,
    DEFAULT_MAX_CLIENT_LOAD,
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_PRESIGNED_URL_DEFAULT_TTL,
    DEFAULT_PRESIGNED_URL_MAX_TTL,
    PRESIGNED_URL_HARD_CEILING,
    peek_db_path,
)
from another_s3_manager.utils import normalize_base_path

logger = logging.getLogger(__name__)

# Names callers import from this module; configuration/ is their home.
ConfigInvalid = configuration.ConfigInvalid
StoredNameInvalid = configuration.StoredNameInvalid
ConfigUpdateError = configuration.ConfigUpdateError
ConfigConflict = configuration.ConfigConflict
DocumentError = configuration.DocumentError
GrantPruningError = configuration.GrantPruningError
ROLE_SECRET_FIELDS = configuration.ROLE_SECRET_FIELDS
sse_key_env_for = storage.sse_key_env_for
_DEFAULT_ROLE_PLACEHOLDER = configuration.DEFAULT_ROLE_PLACEHOLDER
merge_role_security_fields = configuration.merge_role_security_fields
_env_role_unchanged = configuration.env_role_unchanged


def reraise_config_invalid(error: BaseException) -> None:
    """First line of every adapter catch-all: an unusable config is never folded into a generic error."""
    if isinstance(error, (ConfigInvalid, access.ConfigurationChanged)):
        raise error


# Global cache for configuration
_config_cache: Dict[str, Any] = {}
_config_mtime: int = 0
_config_size: int = -1
_config_parsed: tuple[Dict[str, Any], bytes] | None = None
# Process-local: advances when changed file content is published (`Snapshot.authority`).
_config_revision: int = 0
# The database authority. Nothing sets it at runtime yet: config.json is the only authority.
_database_configuration: configuration.DatabaseConfiguration | None = None

# Serializes save and reload (file I/O + cache/mtime publication) across threads.
# R001 moved every request onto a worker-thread pool, so concurrent reloads
# are now real: without this, two threads could both read the file, both
# migrate their own copy, and both write config.json back-to-back. The lock
# does not protect plain reads of `_config_cache` below (those stay lock-free
# and rely on the atomic-rebind argument documented in configuration/service.py).
_config_lock = threading.RLock()

# What configuration/ reads from this module. It is the module itself, so each name is looked
# up when it is used: rebinding the cache or replacing a function here reaches that code too.
_source = sys.modules[__name__]


def load_config(force_reload: bool = False) -> Dict[str, Any]:
    """The effective configuration (file plus environment roles): a private copy of the cache.

    The file is read again when it changed, or when `force_reload` is set. The returned
    dictionary knows its authority (`configuration.Snapshot`): hand it on as it is to an Access
    write that depends on it, a rebuilt plain dictionary can't be rechecked.
    """
    return configuration.load(_source, force_reload)


def current_config() -> Dict[str, Any]:
    """The configuration as it is now, also inside an operation: for the check before each S3 request.

    Only for reading: it shares its content with the cache. An unchanged configuration costs one
    read of the file, or one read of the stored generation, and neither a validation nor a copy.
    """
    return configuration.current(_source)


def is_in_use(config: Mapping[str, Any]) -> bool:
    """Whether this process still works with the configuration `config` was read from. In memory only."""
    authority = getattr(config, "authority", None)
    return authority is None or configuration.in_use(_source, authority)


# One per HTTP request, MCP tool call and console command; see configuration/service.py.
operation = configuration.operation


# The s3manager variable an environment role's encryption field comes from (error texts).
_ENV_SSE_VARIABLES = {"sse_type": "SSE_TYPE", "sse_kms_key_id": "SSE_KEY", "sse_customer_key_env": "SSE_KEY"}


def console() -> configuration.Console:
    """The operator's console (`asm config`), with the configuration key of this deployment."""
    return configuration.Console(_source, configuration_key_source())


def configuration_key_source():
    """Where the configuration key comes from. Creates no directory and loads no configuration."""
    return configuration.select_key_source(os.environ, peek_db_path().parent)


def env_bootstrap() -> accounts.EnvBootstrap:
    """The s3manager environment report, for the startup adapter.

    The parser only maps `SSE_TYPE`/`SSE_KEY` to role fields; the Storage encryption rules
    (key length, HTTPS) run here, and a refusal joins `errors` (so `roles` becomes empty and
    startup exits naming the variable, never its value).
    """
    report = accounts.parse_s3manager_env(os.environ)
    errors: list[str] = []
    for role, source in zip(report.roles, report.sources):
        try:
            # Unsafe or malformed setups only: a missing SSE_KEY is a warning (the parser's)
            # and those roles refuse their requests.
            storage.check_encryption_fields(role)
            key_env = storage.check_key_variable(role, from_env=True)
            customer_key = _customer_key(key_env)
            if key_env is not None and customer_key is not None:
                storage.check_customer_key(key_env, customer_key)
        except storage.InvalidEncryption as error:
            if error.field == "endpoint":
                where = source
            elif error.field == "verify_ssl":
                prefix = source[:-1] if source.endswith("_*") else ""
                where = f"{prefix}SKIP_SSL_VERIFICATION"
            else:
                where = _ENV_SSE_VARIABLES.get(error.field, error.field)
            line = f"{where}: {error.reason}"
            if line not in errors:
                errors.append(line)
    if not errors:
        return report
    return replace(report, roles=(), sources=(), errors=report.errors + tuple(errors))


def env_roles() -> tuple[dict, ...]:
    """Roles synthesized from the s3manager environment; () when inactive or refused.

    Parsed on every call (microseconds), so there is no cache to reset: the process
    environment is authoritative and these roles are never persisted.
    """
    return env_bootstrap().roles


def env_role_names() -> frozenset[str]:
    return frozenset(role["name"] for role in env_roles())


def storage_endpoint_policy() -> accounts.EndpointPolicy:
    return accounts.parse_endpoint_policy(os.getenv("ASM_ALLOWED_STORAGE_ORIGINS"))


def _file_endpoints(roles: list[dict]) -> Iterator[tuple[str, str]]:
    """Only the operator's environment decides which roles are exempt."""
    env = env_role_names()
    for role in roles:
        url = role.get("endpoint_url")
        if url and role.get("name") not in env:
            # Compare legacy file values as validate_role_definition trims them on save.
            if role.get("type") == "s3_compatible" and isinstance(url, str):
                url = url.strip()
            yield role.get("name", ""), url


def storage_endpoint_inventory(roles: list[dict]) -> list[str]:
    """Report only origins, even if a legacy URL contains credentials or query data."""
    origins = []
    for _, url in _file_endpoints(roles):
        try:
            origins.append(str(accounts.endpoint_origin(url)))
        except ValueError:
            origins.append("<invalid endpoint>")
    return list(dict.fromkeys(origins))


def check_changed_endpoints(roles: list[dict], old_roles: list[dict]) -> None:
    policy = storage_endpoint_policy()
    previous = dict(_file_endpoints(old_roles))
    for name, url in _file_endpoints(roles):
        if url != previous.get(name):
            policy.validate_endpoint(name, url)


def file_config() -> Dict[str, Any]:
    """The file-only config (no environment roles), freshly reloaded."""
    return configuration.file_document(_source)


def redacted_export() -> str:
    """The settings as a downloadable document: no environment roles and no secrets."""
    return configuration.redacted_export(_source)


def role_name_changes(payload_names, old_config: Dict[str, Any]) -> tuple[set, set]:
    """(added, removed) role names of a save; environment roles are never added or removed."""
    return configuration.role_name_changes(payload_names, old_config, env_role_names())


def default_placeholder_yielded() -> bool:
    """True when config.json's untouched first-boot `Default` placeholder yields to an environment role."""
    if "Default" not in env_role_names():
        return False
    return any(role == _DEFAULT_ROLE_PLACEHOLDER for role in file_config().get("roles", []) or [])


def default_lazy_loading() -> bool:
    """`enable_lazy_loading` when config.json does not set it."""
    return os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true"


def resolve_max_file_size(config: Optional[Dict[str, Any]] = None) -> int:
    """Resolve the upload size limit in bytes — the single source of truth.

    Precedence: admin-editable config `max_file_size` -> `MAX_FILE_SIZE` env
    var -> 100 MB default. Shared by main.py's upload body-guard middleware,
    the web upload route handler, and mcp_server.py's upload_file tool, so
    all three enforcement points can never drift from each other (see
    backlog finding: the two resolvers used to be hand-copied and could
    silently diverge).

    `config` may be passed in by a caller that already loaded it this
    request (e.g. mcp_server.py's upload_file, which needs the config dict
    for assert_write_allowed anyway) to avoid a redundant load_config call.
    Defaults to loading it fresh when omitted.
    """
    if config is None:
        config = load_config(force_reload=False)
    max_file_size = config.get("max_file_size")
    if max_file_size is None:
        return int(os.getenv("MAX_FILE_SIZE", str(DEFAULT_MAX_FILE_SIZE)))
    return int(max_file_size)


def resolve_max_client_load(config: Dict[str, Any], *, env_fallback: bool = True) -> int:
    """Resolve the client-load listing cap: config `max_client_load` -> env -> default.

    `env_fallback=False` is the client-load listing's variant, which never read
    `MAX_CLIENT_LOAD` (spec D6; only reachable when the key is missing, because
    the config migration always writes it).
    """
    value = config.get("max_client_load")
    if value is None:
        if env_fallback:
            return int(os.getenv("MAX_CLIENT_LOAD", str(DEFAULT_MAX_CLIENT_LOAD)))
        return DEFAULT_MAX_CLIENT_LOAD
    return int(value)


def resolve_global_read_cap(config: Dict[str, Any]):
    """The instance-wide MCP read cap (`mcp_global_max_read_bytes`), default the Access ceiling."""
    return config.get("mcp_global_max_read_bytes", access.MAX_READ_BYTES_CEILING)


def _customer_key(key_env: Optional[str]) -> Optional[bytes]:
    value = os.environ.get(key_env, "") if key_env else ""
    # Raw bytes as the process received them (upstream uses []byte(SSE_KEY)).
    return value.encode("utf-8", "surrogateescape") if value else None


def resolve_role_encryption(role: Dict[str, Any], *, from_env: Optional[bool] = None) -> storage.Encryption:
    """A role's server-side encryption, with its SSE-C key read from the variable it names.

    The only environment read for SSE. An environment (s3manager) role reads `SSE_KEY`; a
    config.json role reads only `sse_key_env_for(name)`. `from_env=None` decides by the role
    name (a file role can never share a name with an environment role). Raises
    storage.InvalidEncryption (a ValueError) naming the field or variable, never a value;
    an SSE-C role whose variable isn't set is refused here, per request.
    """
    if from_env is None:
        from_env = role.get("sse_type") == "SSE-C" and role.get("name") in env_role_names()
    key_env = storage.check_key_variable(role, from_env=from_env)
    return storage.encryption_from_role(role, _customer_key(key_env))


def check_roles_encryption(roles: list) -> None:
    """Refuse the first config.json role whose encryption settings are invalid (ValueError naming the role).

    Callers pass file roles only, so `SSE_KEY` is refused here. Two SSE-C roles may not map to
    one key variable. A key variable that isn't set is accepted everywhere (save, reload,
    startup): that role alone refuses its requests until the key exists. A set key must be
    exactly 32 bytes.
    """
    variables: Dict[str, Any] = {}
    for role in roles or []:
        if not isinstance(role, dict):
            continue
        name = role.get("name")
        try:
            storage.check_encryption_fields(role)
            key_env = storage.check_key_variable(role, from_env=False)
            if key_env is not None:
                customer_key = _customer_key(key_env)
                if customer_key is not None:
                    storage.check_customer_key(key_env, customer_key)
        except storage.InvalidEncryption as error:
            raise ValueError(f"role '{name}': {error}") from None
        if key_env is not None:
            if key_env in variables:
                raise ValueError(
                    f"role '{name}': its SSE-C key variable {key_env} is also the variable of role "
                    f"'{variables[key_env]}'; rename one of them"
                )
            variables[key_env] = name


def check_file_roles_encryption_at_startup() -> None:
    """Startup refusal for unsafe or malformed config.json encryption (ValueError naming the role).

    HTTP endpoints, certificate checks off, a wrong key length, variable collisions and invalid
    values stop startup; a missing key does not (see `missing_sse_keys`). Reads the file
    directly so only encryption problems stop startup; any other invalid content keeps
    answering with ConfigInvalid until it is fixed, as before.
    """
    if not CONFIG_FILE.exists():
        return
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return
    roles = raw.get("roles") if isinstance(raw, dict) else None
    if isinstance(roles, list):
        check_roles_encryption(roles)


def missing_sse_keys(roles: list) -> list[tuple[str, str]]:
    """(role name, variable) for every SSE-C role whose key variable isn't set (startup warnings)."""
    missing = []
    for role in roles or []:
        if isinstance(role, dict) and role.get("sse_type") == "SSE-C":
            key_env = role.get("sse_customer_key_env")
            if isinstance(key_env, str) and key_env and not os.environ.get(key_env, ""):
                missing.append((str(role.get("name")), key_env))
    return missing


def require_role_presign_allowed(role_name: str, config: Optional[Dict[str, Any]] = None) -> None:
    """Role name -> its stored role -> may it sign temporary links (raises storage.PresignUnavailable).

    The one service entry point for web (`/api/me`, the presign route) and MCP. An unknown role
    passes: the S3 client refuses it with its own error.
    """
    roles = (config if config is not None else load_config()).get("roles", [])
    role = next((r for r in roles if isinstance(r, dict) and r.get("name") == role_name), None)
    if role is not None:
        storage.require_role_presign_allowed(role)


def sse_key_from_env(role: Dict[str, Any]) -> bool:
    """A config.json SSE-C role whose key variable is set: operator-managed, like environment roles."""
    if role.get("sse_type") != "SSE-C":
        return False
    return bool(os.environ.get(sse_key_env_for(role.get("name")), ""))


# Flags compared as the S3 client reads them (storage.parse_client_bool), with its defaults:
# `verify_ssl: ""` is false to the client, so it differs from a missing (true) flag.
_CONNECTION_FLAG_DEFAULTS = {"use_ssl": True, "verify_ssl": True, "path_style": False, "use_path_style": False}


def _connection_fields(role: Dict[str, Any]) -> Dict[str, Any]:
    fields: Dict[str, Any] = {}
    for key, value in role.items():
        if key in configuration.SSE_ROLE_EDITABLE_FIELDS:
            continue
        if key in _CONNECTION_FLAG_DEFAULTS:
            fields[key] = storage.parse_client_bool(value, _CONNECTION_FLAG_DEFAULTS[key])
        elif value not in (None, "", []) and not (key == "addressing_style" and value == "auto"):
            fields[key] = value
    for key, default in _CONNECTION_FLAG_DEFAULTS.items():
        fields.setdefault(key, default)
    return fields


def check_sse_managed_roles(new_roles: list[dict], old_roles: list[dict]) -> None:
    """Web saves can't redirect an environment-held SSE-C key (ValueError; the route answers 422).

    A config.json role whose `ASM_SSE_KEY_<ROLE>` is set gets that key on every request, so
    whoever controls its endpoint receives the key. Through the web API such a role can't be
    created (or renamed into) and none of its connection, identity or encryption fields can
    change; deleting it and editing description, buckets and delete permission stay allowed.
    The operator edits config.json and restarts. Runs after preserve_role_secrets, so a kept
    secret compares equal.
    """
    existing = {role.get("name"): role for role in old_roles if isinstance(role, dict)}
    for role in new_roles:
        if not isinstance(role, dict):
            continue
        name = role.get("name")
        old = existing.get(name)
        old_managed = old is not None and sse_key_from_env(old)
        if not (old_managed or sse_key_from_env(role)):
            continue
        variable = sse_key_env_for(name)
        if not old_managed:
            raise ValueError(
                f"role '{name}': {variable} is set in the environment, so an SSE-C role that reads it "
                "can only be added in config.json; edit config.json and restart"
            )
        if _connection_fields(role) != _connection_fields(old):
            raise ValueError(
                f"role '{name}': its SSE-C key comes from {variable} in the environment, so only its "
                "description, buckets and delete permission can change here; edit config.json and restart"
            )


def role_encryption_summary(role: Dict[str, Any]) -> Optional[str]:
    """The startup log text for a role's encryption, or None when off; never a key or key ID."""
    mode = role.get("sse_type")
    if mode == "SSE-KMS":
        return "SSE-KMS (key ID set)" if role.get("sse_kms_key_id") else "SSE-KMS (default key)"
    if mode == "SSE-C":
        # Where the key goes: a role created in the UI may point anywhere, so the operator
        # checks this host before setting the variable.
        endpoint = role.get("endpoint_url")
        host = urlparse(endpoint.strip()).hostname if isinstance(endpoint, str) and endpoint.strip() else None
        if isinstance(endpoint, str) and endpoint.strip() and host is None:
            host = urlparse("//" + endpoint.strip()).hostname  # s3manager style: host:port
        return (
            f"SSE-C, type {role.get('type')}, key from {role.get('sse_customer_key_env')}, "
            f"endpoint {host or 'AWS default'}"
        )
    if mode == "SSE-S3":
        return "SSE-S3"
    return None


def is_deletion_disabled(config: Optional[Dict[str, Any]] = None) -> bool:
    """Single deletion gate for the web UI, move jobs and MCP.

    Deletion is off when EITHER env `DISABLE_DELETION=true` OR config
    `disable_deletion` is set. Every delete path must call this instead of
    reading one of the two sources itself (ASM-64: MCP used to check only config).
    """
    from another_s3_manager.access import deletion_disabled

    if config is None:
        if deletion_disabled({}):
            return True
        config = load_config()
    return deletion_disabled(config)


def resolve_move_max_objects(config: Optional[Dict[str, Any]] = None) -> int:
    """Resolve the bounded move enumeration limit, config before environment."""
    if config is None:
        config = load_config(force_reload=False)
    value = config.get("move_max_objects")
    if value is None:
        value = os.getenv("MOVE_MAX_OBJECTS", "50000")
    try:
        return storage.validate_move_max_objects(value)
    except storage.InvalidLimitSetting as error:
        # Startup reports the exception type; keep the historical "ValueError: ..." text.
        raise ValueError(str(error)) from None


def _migrate_config(config: Dict[str, Any]) -> bool:
    """Migrate `config` in place by adding missing fields with default values.

    Takes the dict to migrate as an explicit argument (rather than reaching
    for the module-level `_config_cache`) so callers can migrate a LOCAL,
    not-yet-published dict to completion before ever exposing it as
    `_config_cache` — see load_config's atomic-rebind comment for why that
    matters under concurrent readers.
    """
    config_modified = False

    if "move_max_objects" not in config:
        config["move_max_objects"] = resolve_move_max_objects({})
        config_modified = True

    if "enable_lazy_loading" not in config:
        config["enable_lazy_loading"] = default_lazy_loading()
        config_modified = True
    if "max_file_size" not in config:
        config["max_file_size"] = resolve_max_file_size({})
        config_modified = True
    if "max_client_load" not in config:
        config["max_client_load"] = resolve_max_client_load({})
        config_modified = True
    # Split the legacy `auto_inline_extensions` key (which conflated two unrelated
    # features) into two:
    #   - preview_text_extensions: which TEXT files preview inline in the web UI
    #   - upload_inline_extensions: which uploads get Content-Disposition: inline
    #     (so they open in the browser when served via CDN / presigned URL)
    # Presence of `preview_text_extensions` is the "already migrated" marker, so
    # an admin who clears either list to [] keeps it empty (no re-seed).
    if "preview_text_extensions" not in config:
        from another_s3_manager.constants import (
            DEFAULT_PREVIEW_TEXT_EXTENSIONS,
            DEFAULT_UPLOAD_INLINE_EXTENSIONS,
        )

        legacy = config.get("auto_inline_extensions")
        legacy_list = list(legacy) if isinstance(legacy, list) else None
        # Preserve the current preview behavior verbatim; fall back to the text
        # defaults for fresh installs / configs that never had the key.
        config["preview_text_extensions"] = (
            legacy_list if legacy_list is not None else list(DEFAULT_PREVIEW_TEXT_EXTENSIONS)
        )
        # Upload-inline: preserve every extension the legacy list already made
        # inline (zero regression for admins who customized it) AND union in the
        # pdf+images defaults, so browser-open PDFs are restored even when the
        # legacy list was the text-only re-seed. Fresh installs get just the
        # defaults.
        if "upload_inline_extensions" not in config:
            if legacy_list is not None:
                config["upload_inline_extensions"] = legacy_list + [
                    e for e in DEFAULT_UPLOAD_INLINE_EXTENSIONS if e not in legacy_list
                ]
            else:
                config["upload_inline_extensions"] = list(DEFAULT_UPLOAD_INLINE_EXTENSIONS)
        # Drop the obsolete legacy keys so config.json stops carrying them.
        config.pop("auto_inline_extensions", None)
        config.pop("_auto_inline_seeded", None)
        config_modified = True
    # Password policy defaults — added Phase 4d. Conservative baseline:
    # require length+uppercase+lowercase+digit, leave special opt-in.
    if "password_min_length" not in config:
        config["password_min_length"] = 8
        config_modified = True
    if "password_min_uppercase" not in config:
        config["password_min_uppercase"] = 1
        config_modified = True
    if "password_min_lowercase" not in config:
        config["password_min_lowercase"] = 1
        config_modified = True
    if "password_min_digits" not in config:
        config["password_min_digits"] = 1
        config_modified = True
    if "password_min_special" not in config:
        config["password_min_special"] = 0
        config_modified = True
    # MCP server defaults — added Phase 5
    if "mcp_enabled" not in config:
        config["mcp_enabled"] = True
        config_modified = True
    if "mcp_disable_writes" not in config:
        config["mcp_disable_writes"] = False
        config_modified = True
    if "mcp_text_extensions" not in config:
        config["mcp_text_extensions"] = []
        config_modified = True
    if "mcp_global_max_read_bytes" not in config:
        config["mcp_global_max_read_bytes"] = access.MAX_READ_BYTES_CEILING
        config_modified = True
    # MCP big-bucket ergonomics — added 2026-07-12.
    if "mcp_summary_max_keys" not in config:
        config["mcp_summary_max_keys"] = 50_000
        config_modified = True
    if "mcp_summary_prefix_scan_pages" not in config:
        config["mcp_summary_prefix_scan_pages"] = 20
        config_modified = True
    if "mcp_list_page_size" not in config:
        config["mcp_list_page_size"] = 1000
        config_modified = True
    if "mcp_list_max_page_size" not in config:
        config["mcp_list_max_page_size"] = 10_000
        config_modified = True
    if "presigned_url_default_ttl" not in config or "presigned_url_max_ttl" not in config:
        if "presigned_url_default_ttl" not in config:
            config["presigned_url_default_ttl"] = int(
                os.getenv("PRESIGNED_URL_DEFAULT_TTL", str(DEFAULT_PRESIGNED_URL_DEFAULT_TTL))
            )
            config_modified = True
        if "presigned_url_max_ttl" not in config:
            config["presigned_url_max_ttl"] = int(
                os.getenv("PRESIGNED_URL_MAX_TTL", str(DEFAULT_PRESIGNED_URL_MAX_TTL))
            )
            config_modified = True
    # Note: data_dir is not migrated automatically - it should be set explicitly if needed
    # Note: default_role is optional and not migrated automatically - it should be set explicitly if needed

    return config_modified


def _get_default_config() -> Dict[str, Any]:
    """Get default configuration."""
    from another_s3_manager.constants import (
        DEFAULT_PREVIEW_TEXT_EXTENSIONS,
        DEFAULT_UPLOAD_INLINE_EXTENSIONS,
    )

    return {
        "roles": [] if env_roles() else [dict(_DEFAULT_ROLE_PLACEHOLDER)],
        "enable_lazy_loading": default_lazy_loading(),
        "max_file_size": resolve_max_file_size({}),
        "max_client_load": resolve_max_client_load({}),
        "disable_deletion": False,
        "move_max_objects": resolve_move_max_objects({}),
        # Two independent lists (see migration): text-preview vs upload-inline.
        "preview_text_extensions": list(DEFAULT_PREVIEW_TEXT_EXTENSIONS),
        "upload_inline_extensions": list(DEFAULT_UPLOAD_INLINE_EXTENSIONS),
        "password_min_length": 8,
        "password_min_uppercase": 1,
        "password_min_lowercase": 1,
        "password_min_digits": 1,
        "password_min_special": 0,
        "mcp_enabled": True,
        "mcp_disable_writes": False,
        "mcp_text_extensions": [],
        "mcp_global_max_read_bytes": access.MAX_READ_BYTES_CEILING,
        "mcp_summary_max_keys": 50_000,
        "mcp_summary_prefix_scan_pages": 20,
        "mcp_list_page_size": 1000,
        "mcp_list_max_page_size": 10_000,
        "presigned_url_default_ttl": int(
            os.getenv("PRESIGNED_URL_DEFAULT_TTL", str(DEFAULT_PRESIGNED_URL_DEFAULT_TTL))
        ),
        "presigned_url_max_ttl": int(os.getenv("PRESIGNED_URL_MAX_TTL", str(DEFAULT_PRESIGNED_URL_MAX_TTL))),
    }


def resolve_presigned_ttls(config: Dict[str, Any]) -> tuple[int, int]:
    """Resolve (default_ttl, max_ttl) for presigned URLs in seconds.

    Resolution order per field: config value → env var → hardcoded default.
    `max_ttl` is clamped to the 7-day SigV4 ceiling. If a hand-edited config
    has default > max, the effective default is min(default, max) (logged).
    Garbage values fall back to the hardcoded defaults.
    """

    def _coerce(value: Any, env_name: str, fallback: int) -> int:
        if value is None:
            value = os.getenv(env_name)
        if value is None:
            return fallback
        try:
            return int(value)
        except (ValueError, TypeError):
            logger.warning("Invalid %s value %r — using default %d", env_name, value, fallback)
            return fallback

    max_ttl = _coerce(
        config.get("presigned_url_max_ttl"),
        "PRESIGNED_URL_MAX_TTL",
        DEFAULT_PRESIGNED_URL_MAX_TTL,
    )
    if max_ttl > PRESIGNED_URL_HARD_CEILING:
        logger.warning(
            "presigned_url_max_ttl %d exceeds the 7-day ceiling — clamping to %d",
            max_ttl,
            PRESIGNED_URL_HARD_CEILING,
        )
        max_ttl = PRESIGNED_URL_HARD_CEILING

    default_ttl = _coerce(
        config.get("presigned_url_default_ttl"),
        "PRESIGNED_URL_DEFAULT_TTL",
        DEFAULT_PRESIGNED_URL_DEFAULT_TTL,
    )
    if default_ttl > max_ttl:
        logger.warning(
            "presigned_url_default_ttl %d exceeds max %d — using max as the effective default",
            default_ttl,
            max_ttl,
        )
        default_ttl = max_ttl

    return default_ttl, max_ttl


def is_config_writable() -> bool:
    """
    Check if config file is writable (not read-only).

    Returns:
        True if config file can be written, False otherwise
    """
    if not CONFIG_FILE.exists():
        # If file doesn't exist, check if parent directory is writable
        try:
            CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            test_file = CONFIG_FILE.parent / ".write_test"
            return _can_write_test_file(test_file)
        except (OSError, PermissionError):
            return False

    # Check if file is writable
    try:
        # Try to open file in append mode (doesn't modify content but checks write permission)
        with open(CONFIG_FILE, "a", encoding="utf-8"):
            pass
        return True
    except (OSError, PermissionError):
        return False


def _save_config_internal(config: Dict[str, Any]) -> None:
    """The save itself, for callers that must not go through a wrapped `save_config`."""
    configuration.save_file(_source, config)


def save_config(config: Dict[str, Any], skip_migration: bool = False) -> None:
    """
    Save configuration to file.

    Args:
        config: Configuration dictionary to save
        skip_migration: Accepted for compatibility; a save never migrates

    Raises:
        PermissionError: If config file is read-only
    """
    _save_config_internal(config)


def get_config_value(key: str, default: Any = None, env_var: Optional[str] = None) -> Any:
    """
    Get a configuration value with fallback to environment variable and default.

    Args:
        key: Configuration key
        default: Default value if not found
        env_var: Environment variable name to check if config value is None

    Returns:
        Configuration value
    """
    config = load_config(force_reload=False)
    value = config.get(key)

    if value is None and env_var:
        env_value = os.getenv(env_var)
        if env_value is not None:
            # Try to convert to appropriate type
            if isinstance(default, bool):
                return env_value.lower() == "true"
            elif isinstance(default, int):
                try:
                    return int(env_value)
                except ValueError:
                    return default
            return env_value

    return value if value is not None else default


def _can_write_test_file(test_file: Path) -> bool:
    """Try to write and remove a temporary test file."""
    try:
        test_file.write_text("test")
        test_file.unlink()
        return True
    except (OSError, PermissionError):
        return False


def security_snapshot() -> AbstractContextManager[Dict[str, Any]]:
    """Order config publication and callback commits under one immutable attempt."""
    return configuration.security_snapshot(_source)


def merge_and_validate_update(new: dict, old: dict) -> configuration.ConfigUpdate:
    """Validate updates and clean mappings without writing effective defaults."""
    return configuration.merge_update(new, old, _source)


def prepare_config_update(new: dict, old: dict) -> configuration.ConfigUpdate:
    """Prepare a POST against one snapshot. File reload has separate omission semantics."""
    return configuration.prepare_update(new, old, _source)


def apply_config_update(
    new: dict,
    *,
    load: Callable[..., dict],
    save: Callable[[dict], None],
    prune: Callable[[set[str]], object],
    clear_clients: Callable[[], None],
    log: logging.Logger,
) -> tuple[int, ...]:
    """Serialize snapshot, validation, grant changes, publication and client invalidation."""
    return configuration.publish_update(
        new, _source, load=load, save=save, prune=prune, clear_clients=clear_clients, log=log
    )


def is_stored_in_database() -> bool:
    """Whether the database, not `config.json`, is the authority."""
    return _database_configuration is not None


def parse_settings(raw: bytes) -> dict:
    """The settings a client sends, read strictly. Raises `DocumentError`."""
    return configuration.parse_json(raw, max_bytes=configuration.MAX_INTERCHANGE_BYTES)


def publish_web_update(new: dict, *, actor: dict, expected_generation: int | None) -> configuration.Publication:
    """Publish an administrator's save of the stored configuration (`is_stored_in_database`)."""
    if _database_configuration is None:
        raise RuntimeError("config.json is the authority")
    return _database_configuration.publish_web(new, actor=actor, expected_generation=expected_generation)


def resolve_base_path() -> tuple[str, str | None]:
    """The sub-path ASM is served under and the variable it comes from: ("", None) at the root.

    `BASE_PATH` is always read; s3manager's `ROOT_URL` only while s3manager compatibility is
    active (it is a generic name other software uses for a full URL). Both set and different
    after normalization is refused naming both. Reads the environment on every call (no
    cache: the environment cannot change at runtime). Raises ValueError whose text starts
    with the variable name; startup turns it into a CRITICAL line and exit 1.
    """
    candidates = []
    base_path = os.environ.get("BASE_PATH", "")
    if base_path.strip():
        candidates.append(("BASE_PATH", base_path))
    root_url = env_bootstrap().root_url
    if root_url.strip():
        candidates.append(("ROOT_URL", root_url))
    resolved = []
    for name, raw in candidates:
        try:
            resolved.append((normalize_base_path(raw), name))
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from None
    if len(resolved) == 2 and resolved[0][0] != resolved[1][0]:
        raise ValueError(
            f"BASE_PATH ({resolved[0][0] or '/'}) and ROOT_URL ({resolved[1][0] or '/'}) disagree; set only one of them"
        )
    for value, name in resolved:
        if value:
            return value, name
    return "", None


# The validated base path, resolved once (startup refuses an invalid one before serving).
# Request handling, cookie names and the SPA index read it through base_path().
_base_path_cache: str | None = None


def base_path() -> str:
    """The base path for request handling ("" at the root), resolved on first use and cached.

    Startup (`main.refuse_invalid_base_path`) validates the environment and resets this
    cache; tests that change BASE_PATH/ROOT_URL call `reset_base_path_cache()`.
    """
    global _base_path_cache
    if _base_path_cache is None:
        _base_path_cache = resolve_base_path()[0]
    return _base_path_cache


def reset_base_path_cache() -> None:
    global _base_path_cache
    _base_path_cache = None
