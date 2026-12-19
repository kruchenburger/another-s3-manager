"""Loading, caching and publishing the configuration stored in `config.json`."""

import json
import logging
import os
import tempfile
from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, Protocol

from another_s3_manager import access
from another_s3_manager.configuration import document

# The name operators already see for configuration messages.
logger = logging.getLogger("another_s3_manager.config")


class GrantPruningError(Exception):
    """Publication stopped before a new role could inherit grants."""


class ConfigurationFile(document.UpdateEnvironment, Protocol):
    """The file, its published cache and the setting resolvers, all owned by the `config` module.

    Every attribute is read at use and never copied here, so the state has one owner and
    replacing a name on `config` (the file path, the cache, `is_config_writable`,
    `load_config`) takes effect in this module.
    """

    CONFIG_FILE: Path
    _config_cache: Dict[str, Any]
    _config_mtime: int
    _config_size: int
    # Serializes save and reload (file I/O + cache/mtime publication) across threads.
    _config_lock: AbstractContextManager

    def load_config(self, force_reload: bool = False) -> Dict[str, Any]: ...
    def is_config_writable(self) -> bool: ...
    def _get_default_config(self) -> Dict[str, Any]: ...
    def _migrate_config(self, config: Dict[str, Any], /) -> bool: ...


_migrating: bool = False  # Flag to prevent recursive migration


def load_file(source: ConfigurationFile, force_reload: bool = False) -> Dict[str, Any]:
    """
    Load configuration from file with caching.

    Concurrency: the reload branch (file read + migrate + persist) is
    serialized by `_config_lock` so two threads never race each other's
    reads/writes of config.json. The published cache itself is swapped with a
    single `_config_cache = new_config` assignment — atomic under the GIL —
    only AFTER the freshly-loaded dict has been fully migrated. A concurrent
    reader hitting the `with_env_roles(source._config_cache)` fast path therefore only
    ever observes the OLD fully-migrated dict or the NEW fully-migrated dict, never
    a dict rebound to the raw JSON before migration filled in missing keys.
    """
    if not source.CONFIG_FILE.exists():
        if source._config_cache and source._config_mtime:
            raise ValueError("Configuration file is unavailable")
        # Default config if file doesn't exist
        default_config = source._get_default_config()
        access.oidc_settings(default_config)
        access.mcp_oauth_settings(default_config)
        document.check_env_role_conflicts(default_config, source.env_bootstrap())
        if not source._config_cache:
            source._config_cache = default_config
        return _effective(source)

    current_mtime = source.CONFIG_FILE.stat().st_mtime_ns
    if not (
        force_reload
        or (current_mtime != source._config_mtime or source.CONFIG_FILE.stat().st_size != source._config_size)
        or not source._config_cache
    ):
        return _effective(source)

    with access.role_grants_lock, source._config_lock:
        # Double-checked locking: another thread may have completed the
        # reload (and the migration + persist that comes with it) while this
        # thread was waiting for the lock — re-check before doing it again.
        current_mtime = source.CONFIG_FILE.stat().st_mtime_ns if source.CONFIG_FILE.exists() else current_mtime
        if not (
            force_reload
            or (current_mtime != source._config_mtime or source.CONFIG_FILE.stat().st_size != source._config_size)
            or not source._config_cache
        ):
            return _effective(source)

        # Load main config file into a LOCAL variable — NOT the published cache —
        # so migration completes before anything becomes visible to readers.
        # The file is authoritative on reload: no omission-preserving merge, so a key
        # deleted from the file (rules, the auth block, mode) takes effect exactly as
        # on restart. Invalid content raises ConfigInvalid and is never published to the cache.
        try:
            with open(source.CONFIG_FILE, "r", encoding="utf-8") as f:
                new_config = json.load(f)
            if not isinstance(new_config, dict):
                raise ValueError("Configuration must be an object")
            access.oidc_settings(new_config)
            access.mcp_oauth_settings(new_config)
            document.check_env_role_conflicts(new_config, source.env_bootstrap())
            for role in new_config.get("roles", []):
                name = role.get("name")
                if isinstance(name, str) and (problem := access.stored_name_problem(name)):
                    raise document.StoredNameInvalid(f"Role name {problem}")
            document.normalize_allowed_buckets(new_config.get("roles", []))
            source.check_roles_encryption(new_config.get("roles", []))
        except ValueError as error:
            raise document.ConfigInvalid(str(error)) from None
        for role in new_config.get("roles", []):
            if "allow_delete" in role and type(role["allow_delete"]) is not bool:
                logger.warning("Non-boolean allow_delete for role '%s'; deletion denied", role.get("name"))

        # Migrate config: add missing fields if they don't exist.
        # Prevent recursive migration calls.
        global _migrating
        if not _migrating:
            _migrating = True
            try:
                if source._migrate_config(new_config):
                    # Try to save migrated config, but skip if file is read-only.
                    try:
                        save_file(source, new_config, authoritative=True)
                        # save_file already performs the atomic rebind of
                        # _config_cache/_config_mtime — nothing left to do here.
                        return _effective(source)
                    except PermissionError:
                        # Config file is read-only, migration applied in memory only.
                        pass
            finally:
                _migrating = False

        # Atomic publish: a bare attribute rebind is a single bytecode op
        # under the GIL, so this is the moment concurrent readers flip from
        # seeing the old complete dict to the new complete (already-migrated)
        # one — there is no half-built state for them to observe.
        source._config_cache = new_config
        source._config_mtime = current_mtime
        source._config_size = source.CONFIG_FILE.stat().st_size
        return _effective(source)


def _effective(source: ConfigurationFile) -> Dict[str, Any]:
    """The published file configuration with the environment roles overlaid."""
    return document.with_env_roles(source._config_cache, source.env_bootstrap())


def save_file(source: ConfigurationFile, config: Dict[str, Any], *, authoritative: bool = False) -> None:
    """
    Replace config.json atomically and publish the saved content to the cache.

    `authoritative` is set only when persisting a migrated file reload: that content
    came from the file itself, so omitted security keys must not be merged back.
    Raises PermissionError if the file is read-only.
    """
    with access.role_grants_lock, source._config_lock:
        if not authoritative:
            config = document.preserve_auth_fields(config, source._config_cache)
        access.oidc_settings(config)
        access.mcp_oauth_settings(config)
        config = deepcopy(config)
        # Defensive: an environment role (and its secret) never reaches the file, even
        # through a load -> save round trip. Names only in the log.
        env_names = source.env_role_names()
        if env_names and isinstance(config.get("roles"), list):
            stored_roles = (source._config_cache or {}).get("roles", []) or []
            config["roles"] = document.without_env_roles(config["roles"], env_names, stored_roles)
        document.normalize_allowed_buckets(config.get("roles", []))
        # Check if config is writable before attempting to save
        if not source.is_config_writable():
            raise PermissionError("Configuration file is read-only. Cannot save changes.")

        path = source.CONFIG_FILE
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, prefix=".config-", suffix=".tmp", delete=False
            ) as f:
                temporary = Path(f.name)
                json.dump(config, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        source._config_cache = config
        if path.exists():
            source._config_mtime = path.stat().st_mtime_ns
            source._config_size = path.stat().st_size


def file_document(source: ConfigurationFile) -> Dict[str, Any]:
    """The file-only config (no environment roles), freshly reloaded: the export's source."""
    source.load_config(force_reload=True)
    return deepcopy(source._config_cache)


@contextmanager
def security_snapshot(source: ConfigurationFile):
    """Order config publication and callback commits under one immutable attempt."""
    with access.role_grants_lock, source._config_lock:
        yield deepcopy(source.load_config(force_reload=True))


def publish_update(
    new: dict,
    source: document.UpdateEnvironment,
    *,
    load: Callable[..., dict],
    save: Callable[[dict], None],
    prune: Callable[[set[str]], object],
    clear_clients: Callable[[], None],
    log: logging.Logger,
) -> tuple[int, ...]:
    """Serialize snapshot, validation, grant changes, publication and client invalidation."""
    with access.role_grants_lock:
        document.require_roles(new)
        candidate = document.prepare_update(new, load(force_reload=True), source)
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
