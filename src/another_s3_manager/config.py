"""
Configuration management module
"""

import json
import logging
import os
import re
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from another_s3_manager import access, accounts, storage
from another_s3_manager.constants import (
    CONFIG_FILE,
    DEFAULT_MAX_CLIENT_LOAD,
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_PRESIGNED_URL_DEFAULT_TTL,
    DEFAULT_PRESIGNED_URL_MAX_TTL,
    PRESIGNED_URL_HARD_CEILING,
)
from another_s3_manager.utils import normalize_base_path

logger = logging.getLogger(__name__)


class ConfigInvalid(Exception):
    """The config file was refused on (re)load; it is never applied and every read raises until it is fixed.

    Deliberately NOT a ValueError: adapters translate ValueError into 400 / tool
    errors, and an invalid config must never be mistaken for a bad request. Web
    answers 503 and MCP tools CONFIG_INVALID, both with `public_message()`.
    """

    def public_message(self) -> str:
        """The one operator-facing reason, shared by every adapter."""
        return f"config.json is invalid and was not applied; fix the file: {self}"


class StoredNameInvalid(ConfigInvalid):
    """The configured database cannot store a role name or issuer. Also fatal at startup."""


def reraise_config_invalid(error: BaseException) -> None:
    """First line of every adapter catch-all: an invalid config is never folded into a generic error."""
    if isinstance(error, ConfigInvalid):
        raise error


# Global cache for configuration
_config_cache: Dict[str, Any] = {}
_config_mtime: int = 0
_config_size: int = -1
_migrating: bool = False  # Flag to prevent recursive migration

# Serializes save and reload (file I/O + cache/mtime publication) across threads.
# R001 moved every request onto a worker-thread pool, so concurrent reloads
# are now real: without this, two threads could both read the file, both
# migrate their own copy, and both write config.json back-to-back. The lock
# does not protect plain reads of `_config_cache` below (those stay lock-free
# and rely on the atomic-rebind argument documented in load_config).
_config_lock = threading.RLock()


def load_config(force_reload: bool = False) -> Dict[str, Any]:
    """
    Load configuration from file with caching.

    Concurrency: the reload branch (file read + migrate + persist) is
    serialized by `_config_lock` so two threads never race each other's
    reads/writes of config.json. The published cache itself is swapped with a
    single `_config_cache = new_config` assignment — atomic under the GIL —
    only AFTER the freshly-loaded dict has been fully migrated. A concurrent
    reader hitting the `return deepcopy(_config_cache)` fast path therefore only ever
    observes the OLD fully-migrated dict or the NEW fully-migrated dict, never
    a dict rebound to the raw JSON before migration filled in missing keys.
    """
    global _config_cache, _config_mtime, _config_size

    if not CONFIG_FILE.exists():
        if _config_cache and _config_mtime:
            raise ValueError("Configuration file is unavailable")
        # Default config if file doesn't exist
        default_config = _get_default_config()
        access.oidc_settings(default_config)
        access.mcp_oauth_settings(default_config)
        _check_env_role_conflicts(default_config)
        if not _config_cache:
            _config_cache = default_config
        return _with_env_roles(_config_cache)

    current_mtime = CONFIG_FILE.stat().st_mtime_ns
    if not (
        force_reload
        or (current_mtime != _config_mtime or CONFIG_FILE.stat().st_size != _config_size)
        or not _config_cache
    ):
        return _with_env_roles(_config_cache)

    with access.role_grants_lock, _config_lock:
        # Double-checked locking: another thread may have completed the
        # reload (and the migration + persist that comes with it) while this
        # thread was waiting for the lock — re-check before doing it again.
        current_mtime = CONFIG_FILE.stat().st_mtime_ns if CONFIG_FILE.exists() else current_mtime
        if not (
            force_reload
            or (current_mtime != _config_mtime or CONFIG_FILE.stat().st_size != _config_size)
            or not _config_cache
        ):
            return _with_env_roles(_config_cache)

        # Load main config file into a LOCAL variable — NOT the module cache —
        # so migration completes before anything becomes visible to readers.
        # The file is authoritative on reload: no omission-preserving merge, so a key
        # deleted from the file (rules, the auth block, mode) takes effect exactly as
        # on restart. Invalid content raises ConfigInvalid and is never published to the cache.
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                new_config = json.load(f)
            if not isinstance(new_config, dict):
                raise ValueError("Configuration must be an object")
            access.oidc_settings(new_config)
            access.mcp_oauth_settings(new_config)
            _check_env_role_conflicts(new_config)
            for role in new_config.get("roles", []):
                name = role.get("name")
                if isinstance(name, str) and (problem := access.stored_name_problem(name)):
                    raise StoredNameInvalid(f"Role name {problem}")
            _normalize_allowed_buckets(new_config.get("roles", []))
            check_roles_encryption(new_config.get("roles", []))
        except ValueError as error:
            raise ConfigInvalid(str(error)) from None
        for role in new_config.get("roles", []):
            if "allow_delete" in role and type(role["allow_delete"]) is not bool:
                logger.warning("Non-boolean allow_delete for role '%s'; deletion denied", role.get("name"))

        # Migrate config: add missing fields if they don't exist.
        # Prevent recursive migration calls.
        global _migrating
        if not _migrating:
            _migrating = True
            try:
                if _migrate_config(new_config):
                    # Try to save migrated config, but skip if file is read-only.
                    # Use internal function to avoid recursion if save_config is wrapped.
                    try:
                        _save_config_internal(new_config, skip_migration=True, authoritative=True)
                        # _save_config_internal already performs the atomic
                        # rebind of _config_cache/_config_mtime — nothing left
                        # to do here.
                        return _with_env_roles(_config_cache)
                    except PermissionError:
                        # Config file is read-only, migration applied in memory only.
                        pass
            finally:
                _migrating = False

        # Atomic publish: a bare attribute rebind is a single bytecode op
        # under the GIL, so this is the moment concurrent readers flip from
        # seeing the old complete dict to the new complete (already-migrated)
        # one — there is no half-built state for them to observe.
        _config_cache = new_config
        _config_mtime = current_mtime
        _config_size = CONFIG_FILE.stat().st_size
        return _with_env_roles(_config_cache)


# The untouched first-boot placeholder role: it yields to an environment role of the same name.
_DEFAULT_ROLE_PLACEHOLDER = {"name": "Default", "type": "default", "description": "Use default AWS credentials"}
# The secret placeholder a client may send back for a secret it was never shown.
_REDACTED_SECRET = "***REDACTED***"


# The s3manager variable an environment role's encryption field comes from (error texts).
_ENV_SSE_VARIABLES = {"sse_type": "SSE_TYPE", "sse_kms_key_id": "SSE_KEY", "sse_customer_key_env": "SSE_KEY"}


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
            key_env = _check_key_variable(role, True)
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


def _check_changed_endpoints(roles: list[dict], old_roles: list[dict]) -> None:
    policy = storage_endpoint_policy()
    previous = dict(_file_endpoints(old_roles))
    for name, url in _file_endpoints(roles):
        if url != previous.get(name):
            policy.validate_endpoint(name, url)


def _check_env_role_conflicts(config: Dict[str, Any]) -> None:
    """A file role may not share a name with an environment role, except the untouched placeholder."""
    report = env_bootstrap()
    names = {role["name"] for role in report.roles}
    if not names:
        return
    for role in config.get("roles", []) or []:
        if isinstance(role, dict) and role.get("name") in names and role != _DEFAULT_ROLE_PLACEHOLDER:
            raise ConfigInvalid(
                f"role '{role['name']}' is defined in config.json and by environment variables "
                f"({report.source_of(role['name'])}); rename or remove one"
            )


def _with_env_roles(config: Dict[str, Any]) -> Dict[str, Any]:
    """A private copy of the file config with environment roles first and a yielded placeholder removed."""
    result = deepcopy(config)
    env = env_roles()
    if not env:
        return result
    _check_env_role_conflicts(result)
    names = {role["name"] for role in env}
    file_roles = [role for role in result.get("roles", []) or [] if role.get("name") not in names]
    result["roles"] = list(env) + file_roles
    return result


def default_placeholder_yielded() -> bool:
    """True when config.json's untouched first-boot `Default` placeholder yields to an environment role."""
    if "Default" not in env_role_names():
        return False
    return any(role == _DEFAULT_ROLE_PLACEHOLDER for role in file_config().get("roles", []) or [])


def file_config() -> Dict[str, Any]:
    """The file-only config (no environment roles), freshly reloaded: the export's source."""
    load_config(force_reload=True)
    return deepcopy(_config_cache)


def role_name_changes(payload_names, old_config: Dict[str, Any]) -> tuple[set, set]:
    """(added, removed) role names of a save; environment roles are never added or removed.

    Grants are pruned for these names, so an env role left out of (or repeated in) a save
    payload must not count, or every user's grant to it would be deleted.
    """
    env = env_role_names()
    old = {role["name"] for role in old_config.get("roles", []) if role.get("name")}
    payload = set(payload_names)
    return payload - old - env, old - payload - env


def _env_role_unchanged(sent: Dict[str, Any], synthesized: Dict[str, Any]) -> bool:
    """A repeated environment role must be exactly what GET /api/config showed.

    GET hides every ROLE_SECRET_FIELDS value and adds managed_by_env: True (and
    sse_kms_key_id_set when a key ID exists), so a missing, empty or redacted secret and those
    markers are accepted; every other field (description included) must match. Any other
    secret is refused, even the real one: accepting it would confirm a guess.
    """
    sent = dict(sent)
    if sent.get("managed_by_env") is True:
        del sent["managed_by_env"]
    if "sse_kms_key_id_set" in sent and sent["sse_kms_key_id_set"] is bool(synthesized.get("sse_kms_key_id")):
        del sent["sse_kms_key_id_set"]
    expected = {key: value for key, value in synthesized.items() if key not in ROLE_SECRET_FIELDS}
    for key in ROLE_SECRET_FIELDS:
        if sent.pop(key, None) not in (None, "", _REDACTED_SECRET):
            return False
    return sent == expected


def _drop_env_roles_from_update(roles: list) -> list:
    """Refuse an edited environment role, silently drop an unchanged one."""
    report = env_bootstrap()
    synthesized = {role["name"]: role for role in report.roles}
    kept = []
    for role in roles:
        name = role.get("name") if isinstance(role, dict) else None
        if name not in synthesized:
            kept.append(role)
        elif not _env_role_unchanged(role, synthesized[name]):
            raise ValueError(
                f"Role '{name}' is set by environment variables and can't be changed here. "
                f"Change {report.source_of(name)} and restart."
            )
    return kept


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


# Role fields of server-side encryption (ASM-85); `sse_kms_key_id_set` is response-only.
_ROLE_SSE_FIELDS = ("sse_type", "sse_kms_key_id", "sse_customer_key_env")


def merge_role_security_fields(new_roles: list[dict], old_roles: list[dict]) -> None:
    """Preserve omitted role security fields and reject non-boolean input.

    An omitted encryption field keeps its stored value, so an older client never turns
    encryption off by leaving it out; only an explicit `"sse_type": null` does. A kept key ID
    or key variable is dropped when the sent `sse_type` no longer uses it.
    """
    existing = {role.get("name"): role for role in old_roles}
    for role in new_roles:
        old = existing.get(role.get("name"), {})
        if "allow_delete" not in role:
            if "allow_delete" in old:
                role["allow_delete"] = old["allow_delete"]
        if "allow_delete" in role and type(role["allow_delete"]) is not bool:
            raise ValueError("allow_delete must be boolean")
        role.pop("sse_kms_key_id_set", None)
        role.pop("sse_key_from_env", None)
        # Write-only; kept until preserve_role_secrets so a second merge pass acts the same way.
        clear_kms = role.get("sse_kms_key_id_clear", False)
        if type(clear_kms) is not bool:
            raise ValueError("sse_kms_key_id_clear must be boolean")
        kept = {key for key in _ROLE_SSE_FIELDS if key not in role and key in old}
        for key in kept:
            role[key] = deepcopy(old[key])
        if clear_kms:
            # "Use the bucket's default key": drop a kept or blank key ID, keep a newly sent one.
            sent = role.get("sse_kms_key_id")
            if "sse_kms_key_id" in kept or not (isinstance(sent, str) and sent.strip() not in ("", _REDACTED_SECRET)):
                role.pop("sse_kms_key_id", None)
        if "sse_kms_key_id" in kept and role.get("sse_type") != "SSE-KMS":
            del role["sse_kms_key_id"]
        if "sse_customer_key_env" in kept and role.get("sse_type") != "SSE-C":
            del role["sse_customer_key_env"]


# Role types whose saves carry a secret access key.
_SECRET_KEY_ROLE_TYPES = ("credentials", "s3_compatible")


def preserve_role_secrets(new_roles: list[dict], old_roles: list[dict]) -> None:
    """Keep a stored secret that a save sends blank or redacted; a new role must send one.

    The one home of the preserve-on-blank rule for ROLE_SECRET_FIELDS (`POST /api/config`).
    A sent secret is trimmed. `secret_access_key` is required for credentials and
    s3_compatible roles; `sse_kms_key_id` is optional (blank on a new role, or without a
    stored one, means the bucket's default KMS key) and is kept only with SSE-KMS. Raises
    ValueError with the operator-facing reason; the web route answers 400 with it.
    """
    existing = {role.get("name"): role for role in old_roles}
    for role in new_roles:
        role.pop("sse_kms_key_id_clear", None)
        _preserve_kms_key_id(role, existing.get(role.get("name")))
        role_type = role.get("type")
        if role_type not in _SECRET_KEY_ROLE_TYPES:
            continue
        secret = role.get("secret_access_key", "").strip() if role.get("secret_access_key") else ""
        name = role.get("name")
        if secret and secret != _REDACTED_SECRET:
            role["secret_access_key"] = secret
            continue
        if name not in existing:
            raise ValueError(f"secret_access_key is required for new {role_type} role")
        stored = existing[name].get("secret_access_key", "")
        if not stored or stored == _REDACTED_SECRET:
            raise ValueError(f"secret_access_key is required for role '{name}'. Please provide it.")
        role["secret_access_key"] = stored


def _preserve_kms_key_id(role: dict, old: Optional[dict]) -> None:
    if "sse_kms_key_id" not in role:
        return
    value = role["sse_kms_key_id"]
    if isinstance(value, str) and value.strip() not in ("", _REDACTED_SECRET):
        role["sse_kms_key_id"] = value.strip()
        return
    if value is not None and not isinstance(value, str):
        return  # left as sent: the encryption rule refuses it with its reason
    stored = (old or {}).get("sse_kms_key_id")
    if role.get("sse_type") == "SSE-KMS" and isinstance(stored, str) and stored not in ("", _REDACTED_SECRET):
        role["sse_kms_key_id"] = stored
    else:
        del role["sse_kms_key_id"]


# Role fields whose values are secrets: hidden from GET /api/config (and logs), accepted
# back as missing, empty or redacted, and preserved on blank. The one list for all three.
ROLE_SECRET_FIELDS = ("secret_access_key", "sse_kms_key_id")


def sse_key_env_for(role_name: Any) -> str:
    """The one variable a config.json role may read its SSE-C key from: ASM_SSE_KEY_<ROLE>.

    <ROLE> is the role name upper-cased with every character outside A-Z and 0-9 turned
    into `_` (`team-a` -> `ASM_SSE_KEY_TEAM_A`). Binding the variable to the role's own name
    means an admin who controls a role's endpoint can't point it at another role's key,
    the s3manager `SSE_KEY` or any other secret: ASM would send that value to the endpoint.
    Renaming a role changes its variable. `SSE_KEY` belongs to the environment roles only.
    """
    return "ASM_SSE_KEY_" + re.sub(r"[^A-Z0-9]", "_", str(role_name).upper())


def _check_key_variable(role: Dict[str, Any], from_env: Optional[bool]) -> Optional[str]:
    """The SSE-C key variable a role may read (None unless SSE-C with a variable named)."""
    key_env = role.get("sse_customer_key_env")
    if role.get("sse_type") != "SSE-C" or key_env is None:
        return None
    if from_env is None:
        from_env = role.get("name") in env_role_names()
    if not from_env and not re.search(r"[A-Z0-9]", str(role.get("name")).upper()):
        raise storage.InvalidEncryption(
            "name",
            "SSE-C reads its key from a variable named after the role, so the name needs "
            "a letter A-Z or a digit; rename the role",
        )
    expected = "SSE_KEY" if from_env else sse_key_env_for(role.get("name"))
    if key_env != expected:
        raise storage.InvalidEncryption(
            "sse_customer_key_env",
            f"must be {expected}: a role reads its SSE-C key only from the variable named after it",
        )
    return key_env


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
    key_env = _check_key_variable(role, from_env)
    return storage.encryption_from_role(role, _customer_key(key_env))


def _normalize_allowed_buckets(roles: list) -> None:
    """Validate bucket lists on a private copy of file roles before publication."""
    for role in roles:
        if not isinstance(role, dict) or "allowed_buckets" not in role:
            continue
        try:
            role["allowed_buckets"] = accounts.validate_allowed_buckets(role["allowed_buckets"])
        except ValueError as error:
            raise ValueError(f"role '{role.get('name')}': {error}") from None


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
            key_env = _check_key_variable(role, False)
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


# Fields a web admin may still change on an operator-managed SSE-C role; everything else
# decides where the key goes (endpoint, TLS, identity, credentials, encryption).
_SSE_MANAGED_EDITABLE_FIELDS = frozenset({"description", "allowed_buckets", "allow_delete"})
# Flags compared as the S3 client reads them (storage.parse_client_bool), with its defaults:
# `verify_ssl: ""` is false to the client, so it differs from a missing (true) flag.
_CONNECTION_FLAG_DEFAULTS = {"use_ssl": True, "verify_ssl": True, "path_style": False, "use_path_style": False}


def _connection_fields(role: Dict[str, Any]) -> Dict[str, Any]:
    fields: Dict[str, Any] = {}
    for key, value in role.items():
        if key in _SSE_MANAGED_EDITABLE_FIELDS:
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
        config["enable_lazy_loading"] = os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true"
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
        "enable_lazy_loading": os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true",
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


# Store original save_config for internal use (before it might be wrapped)
def _without_env_roles(roles: list, env_names: frozenset) -> list:
    """Save-side strip of environment roles that keeps the untouched `Default` placeholder.

    The placeholder is only hidden while an environment role named `Default` is active
    (the conflict check allows it); keeping it in the file means turning compatibility off
    later gives `Default`, and its users' grants, back. The SPA never sends it (it can't see
    it), so it is carried over from the file as it stands.
    """
    dropped = sorted(r.get("name") for r in roles if r.get("name") in env_names and r != _DEFAULT_ROLE_PLACEHOLDER)
    kept = [r for r in roles if r.get("name") not in env_names]
    if "Default" in env_names:
        position = next((i for i, r in enumerate(roles) if r == _DEFAULT_ROLE_PLACEHOLDER), None)
        if position is None:
            on_file = (_config_cache or {}).get("roles", []) or []
            position = next((i for i, r in enumerate(on_file) if r == _DEFAULT_ROLE_PLACEHOLDER), None)
        if position is not None:
            kept.insert(min(position, len(kept)), dict(_DEFAULT_ROLE_PLACEHOLDER))
    if dropped:
        logger.warning("dropped environment role(s) %s from a config save", ", ".join(dropped))
    return kept


def _save_config_internal(config: Dict[str, Any], skip_migration: bool = False, authoritative: bool = False) -> None:
    """
    Internal save_config implementation (used to avoid recursion when wrapped).

    `authoritative` is set only when persisting a migrated file reload: that content
    came from the file itself, so omitted security keys must not be merged back.
    """
    global _config_cache, _config_mtime, _config_size

    with access.role_grants_lock, _config_lock:
        if not authoritative:
            config = _preserve_auth_fields(config, _config_cache)
        access.oidc_settings(config)
        access.mcp_oauth_settings(config)
        config = deepcopy(config)
        # Defensive: an environment role (and its secret) never reaches the file, even
        # through a load -> save round trip. Names only in the log.
        env_names = env_role_names()
        if env_names and isinstance(config.get("roles"), list):
            config["roles"] = _without_env_roles(config["roles"], env_names)
        _normalize_allowed_buckets(config.get("roles", []))
        # Check if config is writable before attempting to save
        if not is_config_writable():
            raise PermissionError("Configuration file is read-only. Cannot save changes.")

        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=CONFIG_FILE.parent, prefix=".config-", suffix=".tmp", delete=False
            ) as f:
                temporary = Path(f.name)
                json.dump(config, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, CONFIG_FILE)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        _config_cache = config
        if CONFIG_FILE.exists():
            _config_mtime = CONFIG_FILE.stat().st_mtime_ns
            _config_size = CONFIG_FILE.stat().st_size


def save_config(config: Dict[str, Any], skip_migration: bool = False) -> None:
    """
    Save configuration to file.

    Args:
        config: Configuration dictionary to save
        skip_migration: If True, skip migration check (used internally to prevent recursion)

    Raises:
        PermissionError: If config file is read-only
    """
    _save_config_internal(config, skip_migration=skip_migration)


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


@contextmanager
def security_snapshot():
    """Order config publication and callback commits under one immutable attempt."""
    with access.role_grants_lock, _config_lock:
        yield deepcopy(load_config(force_reload=True))


class _ConfigUpdate(dict):
    removed_mapping_rules = ()
    added_roles: set[str]
    removed_roles: set[str]


def _preserve_auth_fields(new, old):
    """Shared omission semantics for every publication entrance."""

    def merge(candidate, previous):
        result = deepcopy(previous)
        for key, value in candidate.items():
            if key in {"auth", "oidc", "role_mapping"}:
                if type(value) is not dict:
                    raise ValueError("Security settings must be objects")
                result[key] = merge(value, previous.get(key, {}))
            else:
                result[key] = deepcopy(value)
        return result

    if not isinstance(new, dict):
        raise ValueError("Configuration must be an object")
    result = _ConfigUpdate(deepcopy(new))
    result.pop("auth_runtime", None)
    for key in ("auth", "mcp_oauth"):
        if key not in result and key in old:
            result[key] = deepcopy(old[key])
    if "auth" in result:
        if type(result["auth"]) is not dict:
            raise ValueError("auth must be an object")
        result["auth"] = merge(result["auth"], old.get("auth", {}))
    return result


_ABSENT = object()


def _require_file_managed_email_linking(result, old):
    """auth.oidc.email_linking is set in config.json only: an omission keeps it, a change is refused."""

    def stored(config):
        auth = config.get("auth")
        oidc = auth.get("oidc") if isinstance(auth, dict) else None
        return oidc.get("email_linking", _ABSENT) if isinstance(oidc, dict) else _ABSENT

    if stored(result) is not stored(old) and stored(result) != stored(old):
        raise ValueError("Set auth.oidc.email_linking in config.json")


def _require_file_managed_mcp_oauth(result, old):
    """mcp_oauth is set in config.json only: an omission keeps it, a change is refused.

    GET /api/config answers {} for an absent object, so a save that sends {} back
    for it is no change and leaves the file without the key.
    """
    stored = old.get("mcp_oauth", {})
    if result.get("mcp_oauth", {}) != stored:
        raise ValueError("Set mcp_oauth in config.json")
    if "mcp_oauth" in old:
        result["mcp_oauth"] = deepcopy(stored)
    else:
        result.pop("mcp_oauth", None)


def merge_and_validate_update(new, old):
    """Validate updates and clean mappings without writing effective defaults."""
    result = _preserve_auth_fields(new, old)
    _require_file_managed_email_linking(result, old)
    _require_file_managed_mcp_oauth(result, old)
    env_names = env_role_names()
    old_file_roles = [r for r in old.get("roles", []) if r.get("name") not in env_names]
    if "roles" not in result:
        result["roles"] = deepcopy(old_file_roles)
    result["roles"] = _drop_env_roles_from_update(result["roles"])
    _normalize_allowed_buckets(result["roles"])
    merge_role_security_fields(result["roles"], old_file_roles)
    access.oidc_settings(result)
    removed = {r.get("name") for r in old_file_roles} - {r.get("name") for r in result["roles"]}
    mapping = result.get("auth", {}).get("oidc", {}).get("role_mapping", {})
    diagnostics = []
    if "rules" in mapping and removed:
        kept = []
        for index, rule in enumerate(mapping["rules"]):
            rule["roles"] = [name for name in rule.get("roles", []) if name not in removed]
            if access.rule_has_effect(rule):
                kept.append(rule)
            else:
                diagnostics.append(index)
        mapping["rules"] = kept
    access.oidc_settings(result)
    result.removed_mapping_rules = tuple(diagnostics)
    return result


class ConfigUpdateError(Exception):
    """A rejected settings update with the original API status and public reason."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class GrantPruningError(Exception):
    """Publication stopped before a new role could inherit grants."""


def _prepare_limits(candidate: dict, old: dict) -> None:
    """Resolve missing settings only when reached, in the same order as submitted values."""
    if "enable_lazy_loading" in candidate:
        storage.validate_lazy_loading(candidate["enable_lazy_loading"])
    elif "enable_lazy_loading" in old:
        candidate["enable_lazy_loading"] = old["enable_lazy_loading"]
    else:
        candidate["enable_lazy_loading"] = os.getenv("ENABLE_LAZY_LOADING", "true").lower() == "true"

    if "max_file_size" in candidate:
        storage.validate_max_file_size(candidate["max_file_size"])
    else:
        candidate["max_file_size"] = old["max_file_size"] if "max_file_size" in old else resolve_max_file_size({})

    try:
        candidate["move_max_objects"] = resolve_move_max_objects(candidate if "move_max_objects" in candidate else old)
    except ValueError:
        raise ConfigUpdateError(400, "move_max_objects must be a positive integer") from None

    if "max_client_load" in candidate:
        candidate["max_client_load"] = storage.validate_max_client_load(candidate["max_client_load"])
    else:
        candidate["max_client_load"] = (
            old["max_client_load"] if "max_client_load" in old else resolve_max_client_load({})
        )

    storage.validate_ttl_settings(candidate, old, ceiling=PRESIGNED_URL_HARD_CEILING)


def _prepare_extensions(candidate: dict, old: dict) -> None:
    for field in ("preview_text_extensions", "upload_inline_extensions"):
        if field not in candidate:
            candidate[field] = old.get(field, [])
            continue
        extensions = candidate[field]
        if not isinstance(extensions, list):
            raise ConfigUpdateError(400, f"{field} must be a list")
        if not all(isinstance(ext, str) for ext in extensions):
            raise ConfigUpdateError(400, f"{field} must contain only strings")
        candidate[field] = [ext.lstrip(".").lower() for ext in extensions if ext.strip()]


def _prepare_mcp_settings(candidate: dict, old: dict) -> None:
    for field in ("mcp_enabled", "mcp_disable_writes"):
        if field in candidate and not isinstance(candidate[field], bool):
            raise ConfigUpdateError(422, f"{field} must be boolean")
    if "mcp_text_extensions" in candidate:
        extensions = candidate["mcp_text_extensions"]
        if not isinstance(extensions, list) or not all(isinstance(ext, str) for ext in extensions):
            raise ConfigUpdateError(422, "mcp_text_extensions must be list of strings")
    storage.validate_mcp_limits(candidate, read_cap_in_range=access.read_cap_in_range)
    for field in (
        "mcp_enabled",
        "mcp_disable_writes",
        "mcp_text_extensions",
        "mcp_global_max_read_bytes",
        "mcp_summary_max_keys",
        "mcp_summary_prefix_scan_pages",
        "mcp_list_page_size",
        "mcp_list_max_page_size",
    ):
        if field not in candidate:
            candidate[field] = old.get(field)


def _require_roles(new: dict) -> None:
    if "roles" not in new:
        raise ConfigUpdateError(400, "Invalid config structure: 'roles' is required")


def prepare_config_update(new: dict, old: dict) -> _ConfigUpdate:
    """Prepare a POST against one snapshot. File reload has separate omission semantics."""
    _require_roles(new)
    old_roles = old.get("roles", [])
    old_names = {role["name"] for role in old_roles if role.get("name")}
    try:
        names = accounts.validate_role_names(new["roles"], old_names)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None
    try:
        candidate = merge_and_validate_update(new, old)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    candidate.added_roles, candidate.removed_roles = role_name_changes(names, old)

    try:
        _prepare_limits(candidate, old)
    except storage.InvalidLimitSetting as error:
        raise ConfigUpdateError(400, str(error)) from None
    _prepare_extensions(candidate, old)
    try:
        access.validate_policy_settings(candidate, old)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None

    roles = candidate["roles"]
    try:
        _prepare_mcp_settings(candidate, old)
        # Keep the second pass: clearing a blank KMS ID while switching modes can fail only here.
        merge_role_security_fields(roles, old_roles)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    try:
        for role in roles:
            # The S3-compatible role validator trims the URL as a string.
            if role.get("type") == "s3_compatible" and not isinstance(role.get("endpoint_url", ""), str):
                raise ConfigUpdateError(422, accounts.invalid_endpoint_message(role["name"]))
            accounts.validate_role_definition(role)
        preserve_role_secrets(roles, old_roles)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None
    try:
        # The operator-managed refusal takes precedence over general encryption errors.
        check_sse_managed_roles(roles, old_roles)
        check_roles_encryption(roles)
        _check_changed_endpoints(roles, old_roles)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    return candidate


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
    with access.role_grants_lock:
        _require_roles(new)
        candidate = prepare_config_update(new, load(force_reload=True))
        if candidate.added_roles:
            try:
                prune(candidate.added_roles)
            except Exception as exc:
                log.exception("Failed to prune grants before role creation")
                raise GrantPruningError from exc
        save(candidate)
        if candidate.removed_roles:
            try:
                prune(candidate.removed_roles)
            except Exception:
                log.exception("Failed to prune grants after role removal")
        clear_clients()
        log.info("S3 client cache cleared after config save")
        return candidate.removed_mapping_rules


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
