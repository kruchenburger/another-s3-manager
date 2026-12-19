"""Loading, caching and publishing the configuration, and the snapshot every operation works with.

The authority is `config.json`, or the database rows once the `config` module holds a
`DatabaseConfiguration` (nothing sets one at runtime yet). Whatever the authority, callers get a
`Snapshot`, and a write that depends on it calls `Snapshot.recheck` inside its transaction.

Lock order: `access.role_grants_lock`, then the configuration lock, then the database writer.
`recheck` runs under the writer, so it takes no lock.
"""

import json
import logging
import os
import tempfile
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, NamedTuple, Protocol

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from another_s3_manager import access, control_record, database
from another_s3_manager.configuration import document, protection
from another_s3_manager.models import AppConfig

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
    # A published configuration and the exact file content it came from.
    _config_parsed: tuple[Dict[str, Any], bytes] | None
    # Advances when a load or save publishes changed content; never stored.
    _config_revision: int
    # The database authority, or None while config.json is the authority.
    _database_configuration: "DatabaseConfiguration | None"
    # Serializes save and reload (file I/O + cache/mtime publication) across threads.
    _config_lock: AbstractContextManager

    def load_config(self, force_reload: bool = False) -> Dict[str, Any]: ...
    def is_config_writable(self) -> bool: ...
    def _get_default_config(self) -> Dict[str, Any]: ...
    def _migrate_config(self, config: Dict[str, Any], /) -> bool: ...


class Authority(NamedTuple):
    """Which configuration a snapshot shows: the file's process-local revision or the stored generation."""

    mode: str
    value: int


@dataclass(frozen=True, eq=False)
class StoredState:
    """What the settings page shows about a stored configuration besides its settings."""

    key_state: str
    # The private-endpoint exception kept from an upgrade is stored and valid.
    endpoint_exception: bool
    approved_roles: frozenset[str]
    # The unusable roles as an administrator may edit them; the snapshot itself has placeholders.
    unavailable_definitions: dict[str, dict]


class Snapshot(dict[str, Any]):
    """A private copy of the effective configuration that remembers which one it is.

    Every caller reads it as the plain dictionary it always was. `authority` and
    `unavailable_roles` (role name -> stable code and safe reason) live beside the content, so
    nothing stored or sent back can supply them, and so does `stored`, which is None while
    `config.json` is the authority. A plain `dict(snapshot)` has none of them.
    """

    def __init__(
        self,
        config: dict,
        authority: Authority,
        check: Callable[[Authority, Session], None],
        unavailable_roles: dict[str, tuple[str, str]] | None = None,
        stored: StoredState | None = None,
    ):
        super().__init__(config)
        self.authority = authority
        self.unavailable_roles = unavailable_roles or {}
        self.stored = stored
        self._check = check

    def recheck(self, session: Session) -> None:
        """Raise `access.ConfigurationChanged` when this is no longer the published configuration.

        For a transaction that already holds the writer lock. A database publication needs that
        lock too, so what passes here stays true until the commit. A file publication needs
        `access.role_grants_lock`: a grant write holds it, so role pruning sees its result, and
        any other write that passed counts as done before the publication.
        """
        self._check(self.authority, session)

    def __deepcopy__(self, memo: dict) -> "Snapshot":
        return Snapshot(deepcopy(dict(self), memo), self.authority, self._check, self.unavailable_roles, self.stored)


def load(source: ConfigurationFile, force_reload: bool = False) -> Dict[str, Any]:
    """The effective configuration from the current authority."""
    stored = source._database_configuration
    return load_file(source, force_reload) if stored is None else stored.load(force_reload)


def current(source: ConfigurationFile) -> Snapshot:
    """The configuration as it is now, for the checks before S3 requests.

    It shares its content with the cache, so it is only for reading: no copy is made. The stored
    generation, or the whole content of the file, is compared on every call; only a difference
    costs a reload.
    """
    stored = source._database_configuration
    if stored is not None:
        return stored.current()
    authority = Authority("file", source._config_revision)
    parsed = source._config_parsed
    try:
        content = source.CONFIG_FILE.read_bytes()
    except OSError:
        content = None
    if parsed is None or parsed[0] is not source._config_cache or parsed[1] != content:
        return load_file(source, force_reload=True)
    return _file_snapshot(source, parsed[0], authority)


def in_use(source: ConfigurationFile, authority: Authority) -> bool:
    """Whether `authority` is what this process loaded last. Reads memory only and takes no lock."""
    stored = source._database_configuration
    return authority == (Authority("file", source._config_revision) if stored is None else stored.installed)


# --- config.json -----------------------------------------------------------------------------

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
            _publish_file_content(source, default_config)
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
            content = source.CONFIG_FILE.read_bytes()
            new_config = json.loads(content.decode("utf-8"))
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
        _publish_file_content(source, new_config, content)
        source._config_mtime = current_mtime
        source._config_size = source.CONFIG_FILE.stat().st_size
        return _effective(source)


def _publish_file_content(source: ConfigurationFile, config: Dict[str, Any], content: bytes | None = None) -> None:
    """Rebind the cache, then advance the revision if the content differs.

    `_effective` reads them in the opposite order, without a lock: a race can pair new content
    with the old revision, which only costs a retry, never old content with the new revision.
    """
    changed = not document.same_json(config, source._config_cache)
    source._config_cache = config
    source._config_parsed = None if content is None else (config, content)
    if changed:
        source._config_revision += 1


def _effective(source: ConfigurationFile) -> Snapshot:
    """A private copy of the published file configuration."""
    authority = Authority("file", source._config_revision)  # before the cache, see _publish_file_content
    return deepcopy(_file_snapshot(source, source._config_cache, authority))


def _file_snapshot(source: ConfigurationFile, config: Dict[str, Any], authority: Authority) -> Snapshot:
    """`config` with the environment roles overlaid, not copied.

    The file keeps its 1.x form, where an empty bucket list means every bucket; callers get the
    one meaning Access knows.
    """

    def check(seen: Authority, _session: Session) -> None:
        # In memory only: reading the file here would take the configuration lock under the writer.
        if source._config_revision != seen.value:
            raise access.ConfigurationChanged

    config = document.with_env_roles(config, source.env_bootstrap())
    if roles := config.get("roles"):
        config = {**config, "roles": document.read_legacy_bucket_lists(roles)}
    return Snapshot(config, authority, check)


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
            content = temporary.read_bytes()
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        _publish_file_content(source, config, content)
        if path.exists():
            source._config_mtime = path.stat().st_mtime_ns
            source._config_size = path.stat().st_size


def file_document(source: ConfigurationFile) -> Dict[str, Any]:
    """The file-only config (no environment roles), freshly reloaded."""
    source.load_config(force_reload=True)
    return deepcopy(source._config_cache)


def redacted_export(source: ConfigurationFile) -> str:
    """The settings as a schema-2 document without environment roles, secrets or protection data."""
    if (stored := source._database_configuration) is not None:
        return stored.redacted_export()
    legacy = file_document(source)
    legacy.pop("schema_version", None)  # the file is always read in its 1.x form
    return document.dump_interchange(document.convert_legacy(legacy), redacted=True)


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
    """Serialize snapshot, validation, grant changes, publication and client invalidation.

    The file keeps the 1.x form. A versioned save could mean "no buckets" by an empty list, which
    the file would read as every bucket, so it is refused.
    """
    if "schema_version" in new:
        raise document.DocumentError("CONFIG_VERSION_UNSUPPORTED", "config.json has no schema version")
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


# --- One snapshot per operation --------------------------------------------------------------


class _Operation:
    """What one request, tool call, job unit or console command works with."""

    def __init__(self) -> None:
        self.snapshot: _Loaded | None = None
        self.closed = False


_operation: ContextVar[_Operation | None] = ContextVar("asm_configuration_operation", default=None)


@contextmanager
def operation():
    """One operation boundary: the stored configuration is read once, at the first use inside.

    Later `load_config()` calls inside get copies of that snapshot; `force_reload` reads again
    and moves the operation to what it found. Outside any operation every load is a boundary of
    its own, which is what move jobs want. `config.json` is never pinned: each load notices an
    edited file, as it always did, so no revocation arrives later than before.

    A nested call starts an operation of its own, and a closed one is ignored: an MCP session
    task keeps a copy of the context of the request that created it.
    """
    current = _Operation()
    token = _operation.set(current)
    try:
        yield
    finally:
        current.closed = True
        _operation.reset(token)


def _current_operation() -> _Operation | None:
    current = _operation.get()
    return None if current is None or current.closed else current


# --- The stored configuration ----------------------------------------------------------------

_MAX_GENERATION = 2**63 - 1


@dataclass(frozen=True, eq=False)
class _Stored:
    generation: int
    document: document.StoredDocument


@dataclass(frozen=True, eq=False)
class _Loaded:
    """One published generation, ready to copy."""

    generation: int
    config: dict
    unavailable_roles: dict[str, tuple[str, str]]
    document: document.StoredDocument
    state: StoredState


@dataclass(frozen=True, eq=False)
class Change:
    """What a writer wants stored instead of the current document.

    `publish` works out the grants and the SSO references of added and removed roles itself;
    `removed_mapping_rules` only reports rules the preparation has already dropped.
    """

    document: document.StoredDocument
    removed_mapping_rules: tuple[int, ...] = ()


@dataclass(frozen=True)
class Publication:
    generation: int
    changed: bool
    # What this call published, whatever is stored by now. Holds secrets, so it has no repr.
    snapshot: Snapshot = field(repr=False)
    removed_mapping_rules: tuple[int, ...] = ()


# Built once: it runs before every S3 request.
_STORED_GENERATION = select(AppConfig.generation).where(AppConfig.id == 0)


def _read_generation(session: Session) -> int | None:
    return session.scalar(_STORED_GENERATION)


def _read_stored(session: Session) -> _Stored:
    """Both rows in one statement, refused unless together they are a usable database configuration."""
    rows = session.execute(
        select(AppConfig.id, AppConfig.generation, AppConfig.control, AppConfig.document).order_by(AppConfig.id)
    ).all()
    if [row.id for row in rows] != [0, 1]:
        raise document.ConfigUnavailable("no configuration is stored")
    control_row, row = rows
    try:
        control = control_record.parse(control_row.control)
        if control.mode != "database" or control.downgrade_target is not None:
            problem = "the stored configuration is not active"
        elif control_row.generation != row.generation:
            problem = "the stored generations differ"
        else:
            return _Stored(row.generation, document.parse_stored(row.document))
    except control_record.ControlInvalid as error:
        problem = f"control record: {error}"
    except document.DocumentError as error:
        problem = f"stored document: {error.reason}"
    raise document.ConfigUnavailable(problem)


class DatabaseConfiguration:
    """The configuration stored in `app_config`: read, cached and published here only.

    Create it after the database is ready: finding the default database file reads the
    configuration itself. `clear_clients` runs whenever another generation takes over.
    """

    def __init__(
        self, source: ConfigurationFile, key_source: protection.KeySource, clear_clients: Callable[[], None]
    ) -> None:
        self._source = source
        self._key_source = key_source
        self._clear_clients = clear_clients
        self._current: _Loaded | None = None
        # One switch at a time. Always the innermost lock; `clear_clients` must not load the configuration.
        self._install_lock = threading.Lock()

    @property
    def installed(self) -> Authority | None:
        """The generation this process works with, None while it switches to another one."""
        current = self._current
        return None if current is None else Authority("database", current.generation)

    # Reading takes no configuration lock: the stored generation is compared on every read, so
    # two racing loads cost at most one more reload.

    def load(self, force_reload: bool = False) -> Snapshot:
        return deepcopy(self._snapshot(self._load(force_reload)))

    def current(self) -> Snapshot:
        """The stored generation as it is now. It shares its content with the cache: only for reading."""
        return self._snapshot(self._load(force_reload=True))

    def _snapshot(self, loaded: _Loaded) -> Snapshot:
        """It shares its content with the cache: copy it before it leaves this module."""
        return Snapshot(
            loaded.config,
            Authority("database", loaded.generation),
            self._recheck,
            loaded.unavailable_roles,
            loaded.state,
        )

    def redacted_export(self) -> str:
        config = self._load(force_reload=True).document.config
        roles = [
            {**document.editable_role(role), **{key: role[key] for key in document.ROLE_SECRET_FIELDS if key in role}}
            for role in config["roles"]
            if isinstance(role, dict)
        ]
        return document.dump_interchange({**config, "roles": roles}, redacted=True)

    def _load(self, force_reload: bool) -> _Loaded:
        current = _current_operation()
        loaded = current.snapshot if current is not None and not force_reload else None
        if loaded is None:
            loaded = self._read_fresh()
            if current is not None:
                current.snapshot = loaded
        return loaded

    def _read_fresh(self) -> _Loaded:
        """The cached generation when it is still the stored one, else the stored document."""
        try:
            with database.session_scope() as session:
                generation = _read_generation(session)
                current = self._current
                if current is not None and current.generation == generation:
                    return current
                stored = _read_stored(session)
            loaded = self._open(stored)
        except (SQLAlchemyError, database.DatabaseError) as error:
            logger.error("The stored configuration can't be read (%s)", type(error).__name__)
            raise document.ConfigUnavailable("the database can't be read") from None
        except document.ConfigUnavailable as error:
            logger.error("The stored configuration was refused: %s", error)
            raise
        try:
            self._install(loaded)
        except Exception as error:
            logger.error("The stored configuration can't be activated (%s)", type(error).__name__)
            raise document.ConfigUnavailable("the configuration can't be activated") from None
        return loaded

    def _recheck(self, seen: Authority, session: Session) -> None:
        if _read_generation(session) != seen.value:
            if (current := _current_operation()) is not None:
                # The retry of this write must see the new generation.
                current.snapshot = None
            raise access.ConfigurationChanged

    def _key_ring(self) -> protection.KeyRing | None:
        """None as well when the source broke after startup: the roles that need it are unavailable."""
        try:
            return protection.read_key_ring(self._key_source)
        except protection.KeySourceError as error:
            logger.error("The configuration key can't be used: %s", error)
            return None

    def _open(self, stored: _Stored) -> _Loaded:
        opened = protection.open_document(stored.document, self._key_ring())
        roles: dict[str, dict] = {}
        unavailable, definitions = {}, {}
        for stored_role, role in zip(stored.document.config["roles"], opened.roles, strict=True):
            if role.name is None:
                continue
            if role.role is not None:
                roles[role.name] = role.role
                continue
            unavailable[role.name] = (role.unavailable or "", role.reason or "")
            roles[role.name] = document.unavailable_role(stored_role)
            definitions[role.name] = document.editable_role(stored_role)
            if stored_role.get("sse_kms_key_id") not in (None, ""):
                definitions[role.name]["sse_kms_key_id_set"] = True
        config = {**deepcopy(stored.document.config), "roles": list(roles.values())}
        try:
            access.oidc_settings(config)
            access.mcp_oauth_settings(config)
        except ValueError as error:
            raise document.ConfigUnavailable(str(error)) from None
        state = StoredState(
            opened.key_state,
            opened.endpoint_exception == "valid",
            frozenset(role.name for role in opened.roles if role.approved and role.name is not None),
            definitions,
        )
        effective = document.with_env_roles(config, self._source.env_bootstrap())
        return _Loaded(stored.generation, effective, unavailable, stored.document, state)

    def _install(self, loaded: _Loaded) -> None:
        """Switch to another generation: the old clients go first, the snapshot comes last.

        A failure in between leaves no snapshot, so the next use reads the stored row again. A
        reader that was overtaken by a publication installs nothing. The stored generation
        decides that, not the higher number: a restored database may hold a lower one.
        """
        with self._install_lock:
            current = self._current
            if current is not None and current.generation == loaded.generation:
                return
            try:
                with database.session_scope() as session:
                    overtaken = _read_generation(session) != loaded.generation
            except Exception:
                self._current = None
                raise
            if overtaken:
                return
            self._current = None
            self._clear_clients()
            self._current = loaded

    # Publishing. Web saves, console commands and approvals share `publish`.

    def publish_web(self, new: dict, *, actor: dict, expected_generation: int | None) -> Publication:
        """Publish an administrator's save, prepared against the generation the page was loaded with.

        None means the client didn't say: the save applies to whatever is stored now.
        """

        def prepare(stored: document.StoredDocument, ring: protection.KeyRing | None) -> Change:
            opened = protection.open_document(stored, ring)
            candidate = document.prepare_web_publication(
                new,
                stored.config,
                self._source,
                unavailable={role.name for role in opened.roles if role.unavailable and role.name is not None},
                locked=protection.web_locked_roles(stored, opened),
            )
            if protection.needs_key(candidate, stored):
                ring = self._ring_for_new_values(stored, ring)
            return Change(
                protection.protect_update(dict(candidate), stored, ring), tuple(candidate.removed_mapping_rules)
            )

        return self.publish(
            prepare,
            expected_generation=expected_generation,
            updated_by=f"user:{int(actor['id'])}",
            check_writer=lambda session: access.require_current_admin(session, actor),
        )

    def publish(
        self,
        prepare: Callable[[document.StoredDocument, protection.KeyRing | None], Change],
        *,
        expected_generation: int | None,
        updated_by: str,
        check_writer: Callable[[Session], object],
    ) -> Publication:
        """Store one change with its grants, or nothing.

        Names that the change adds or removes lose their grants and explicit defaults, removed
        ones also their SSO mapping references, whoever prepared it.

        Raises ConfigConflict when another generation is stored, whatever `check_writer` and
        `prepare` raise, and DocumentError `CONFIG_SAVE_FAILED` when the database refuses. A
        change that stores the same document keeps the generation.
        """
        with access.role_grants_lock, self._source._config_lock:
            written = False
            try:
                with database.session_scope() as session:
                    database.begin_write(session)
                    stored = _read_stored(session)
                    if expected_generation is not None and stored.generation != expected_generation:
                        raise document.ConfigConflict(stored.generation)
                    check_writer(session)
                    change = prepare(stored.document, self._key_ring())
                    added, removed = self._role_name_changes(change.document, stored.document)
                    change = _without_role_references(change, removed)
                    if _same_document(change.document, stored.document):
                        return Publication(stored.generation, False, deepcopy(self._snapshot(self._open(stored))))
                    if stored.generation >= _MAX_GENERATION:
                        raise document.DocumentError("CONFIG_SAVE_FAILED", "the configuration generation is exhausted")
                    generation = stored.generation + 1
                    # Opened before it is stored: what can't be loaded again is never committed.
                    loaded = self._open(_Stored(generation, change.document))
                    pruned = access.prune_role_grants_in_transaction(session, added | removed)
                    written = True
                    _write(session, stored.generation, generation, change.document, updated_by)
            except BaseException as error:
                if written:
                    # The commit may have succeeded with its answer lost: the stored row decides.
                    self._forget()
                if not isinstance(error, (SQLAlchemyError, database.DatabaseError)):
                    raise
                # Driver errors quote the statement and its parameters.
                logger.error("The configuration could not be stored (%s)", type(error).__name__)
                raise document.DocumentError("CONFIG_SAVE_FAILED", "the database refused the change") from None
            self._activate(loaded)
        for name, count in pruned.items():
            logger.info("role_grants_pruned role=%s users=%s", name, count)
        logger.info(
            "Configuration published mode=database generation=%d by=%s fields=%s roles=%d added=%d removed=%d",
            generation,
            updated_by,
            _changed_fields(change.document.config, stored.document.config),
            len(change.document.config["roles"]),
            len(added),
            len(removed),
        )
        return Publication(generation, True, deepcopy(self._snapshot(loaded)), change.removed_mapping_rules)

    def _role_name_changes(
        self, new: document.StoredDocument, old: document.StoredDocument
    ) -> tuple[set[str], set[str]]:
        names = [role["name"] for role in _named_roles(new)]
        return document.role_name_changes(names, {"roles": _named_roles(old)}, self._source.env_role_names())

    def _forget(self) -> None:
        self._current = None
        if (current := _current_operation()) is not None:
            current.snapshot = None

    def _activate(self, loaded: _Loaded) -> None:
        """After the commit. A failure here is not a failed save: the next use reads the stored row."""
        if (current := _current_operation()) is not None:
            current.snapshot = None
        try:
            self._install(loaded)
        except Exception as error:
            logger.error(
                "Configuration generation %d is stored but not active yet (%s); it is loaded again on the next use",
                loaded.generation,
                type(error).__name__,
            )

    def _ring_for_new_values(
        self, stored: document.StoredDocument, ring: protection.KeyRing | None
    ) -> protection.KeyRing:
        try:
            return protection.ring_for_new_values(stored, ring, self._key_source)
        except protection.KeySourceError as error:
            raise document.DocumentError("CONFIG_KEY_UNAVAILABLE", str(error)) from None


def _named_roles(stored: document.StoredDocument) -> list[dict]:
    return [role for role in stored.config["roles"] if isinstance(role, dict) and isinstance(role.get("name"), str)]


def _without_role_references(change: Change, removed: set[str]) -> Change:
    """No SSO rule keeps naming a role this change removes, or it would grant a later namesake."""
    if not removed:
        return change
    config = deepcopy(change.document.config)
    try:
        access.oidc_settings(config)
    except ValueError as error:
        raise document.DocumentError("CONFIG_INVALID", str(error)) from None
    dropped = document.drop_role_references(config, removed, access.rule_has_effect)
    return Change(replace(change.document, config=config), change.removed_mapping_rules + dropped)


def _same_document(left: document.StoredDocument, right: document.StoredDocument) -> bool:
    """Compared as stored, so key order does not count."""
    return document.same_json(json.loads(document.dump_stored(left)), json.loads(document.dump_stored(right)))


def _changed_fields(new: dict, old: dict) -> list[str]:
    return sorted(
        key
        for key in new.keys() | old.keys()
        if key not in new or key not in old or not document.same_json(new[key], old[key])
    )


def _write(session: Session, previous: int, generation: int, stored: document.StoredDocument, updated_by: str) -> None:
    """Both rows move to the same generation."""
    stamp = {"generation": generation, "updated_at": datetime.now(UTC), "updated_by": updated_by}
    for row_id, values in (
        (1, {**stamp, "document": document.dump_stored(stored), "schema_version": document.SCHEMA_VERSION}),
        (0, stamp),
    ):
        result = session.execute(
            update(AppConfig).where(AppConfig.id == row_id, AppConfig.generation == previous).values(**values),
            execution_options={"synchronize_session": False},
        )
        if result.rowcount != 1:
            raise document.DocumentError("CONFIG_SAVE_FAILED", "the stored configuration changed during the save")
