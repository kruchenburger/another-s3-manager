"""Loading, caching and publishing the configuration, and the snapshot every operation works with.

The authority is the database rows while the `config` module holds a `DatabaseConfiguration`, else
the operator's managed file, which is only ever read (`bootstrap` decides at startup). Whatever the
authority, callers get a `Snapshot`, and a write that depends on it calls `Snapshot.recheck` inside
its transaction.

Lock order: `access.role_grants_lock`, then the configuration lock, then the database writer.
`recheck` runs under the writer, so it takes no lock.
"""

import json
import logging
import os
import threading
import traceback
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, NamedTuple, Protocol

from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from another_s3_manager import access, control_record, database
from another_s3_manager.configuration import document, legacy_settings, protection
from another_s3_manager.configuration.source_file import (
    PLAINTEXT_LEFT,
    file_identity,
    os_problem,
    plaintext_leftovers,
    read_operator_file,
)
from another_s3_manager.models import AppConfig
from another_s3_manager.secret_files import create_secret_file

# The name operators already see for configuration messages.
logger = logging.getLogger("another_s3_manager.config")


class ConfigurationFile(document.UpdateEnvironment, Protocol):
    """The file, its published settings and the setting resolvers, all owned by the `config` module.

    Every attribute is read at use and never copied here, so the state has one owner and
    replacing a name on `config` (the file path, `load_config`) takes effect in this module.
    """

    CONFIG_FILE: Path
    LEGACY_CONFIG_FILE: Path
    # The managed file as it was loaded last; None until that worked, and again after it failed.
    _managed: "ManagedFile | None"
    # Advances when a load publishes changed content or the file becomes unusable; never stored.
    _config_revision: int
    # The database authority, or None while the managed file is the authority.
    _database_configuration: "DatabaseConfiguration | None"
    # Serializes reloads and publications across threads.
    _config_lock: AbstractContextManager

    def load_config(self, force_reload: bool = False) -> Dict[str, Any]: ...
    def storage_endpoint_policy(self) -> Any: ...  # accounts.EndpointPolicy
    def customer_key_problem(self, role: Dict[str, Any], /) -> str | None: ...
    def follow_source(self, control: control_record.ControlRecord, /) -> None: ...
    def _get_default_config(self) -> Dict[str, Any]: ...
    def _migrate_config(self, config: Dict[str, Any], /) -> None: ...
    def resolve_presigned_ttls(self, config: Dict[str, Any], /, *, report: bool) -> tuple[int, int]: ...


class Authority(NamedTuple):
    """Which configuration a snapshot shows: "managed" and the file's process-local revision, or
    "database" and the stored generation."""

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
    # The roles whose endpoint URL the redacted export shows with what may be a credential.
    endpoint_credentials: tuple[str, ...]


class Snapshot(dict[str, Any]):
    """A private copy of the effective configuration that remembers which one it is.

    Every caller reads it as the plain dictionary it always was. `authority` and
    `unavailable_roles` (role name -> stable code and safe reason) live beside the content, so
    nothing stored or sent back can supply them, and so does `stored`, which is None for a
    managed file. A plain `dict(snapshot)` has none of them.
    """

    def __init__(
        self,
        config: dict,
        authority: Authority,
        check: Callable[[Authority, Session], None],
        unavailable_roles: dict[str, tuple[str, str]] | None = None,
        stored: StoredState | None = None,
        hold: Callable[[Authority], AbstractContextManager] | None = None,
    ):
        super().__init__(config)
        self.authority = authority
        self.unavailable_roles = unavailable_roles or {}
        self.stored = stored
        self._check = check
        self._hold = hold

    def hold(self) -> AbstractContextManager:
        """Around a write decided on this configuration, entered before its transaction starts.

        A managed file is compared here, because an edit tells nobody: `access.ConfigurationChanged`
        when it was edited or can't be used any more. Inside the block this process follows no newer
        one. The stored configuration needs nothing here: `recheck` reads its generation. The
        caller holds `access.role_grants_lock`.
        """
        return nullcontext() if self._hold is None else self._hold(self.authority)

    def recheck(self, session: Session) -> None:
        """Raise `access.ConfigurationChanged` when this is no longer the published configuration.

        For a transaction that already holds the writer lock. A database publication needs that
        lock too, so what passes here stays true until the commit. A file publication needs
        `access.role_grants_lock`: a grant write holds it, so role pruning sees its result, and
        any other write that passed counts as done before the publication.
        """
        self._check(self.authority, session)

    def __deepcopy__(self, memo: dict) -> "Snapshot":
        config = deepcopy(dict(self), memo)
        return Snapshot(config, self.authority, self._check, self.unavailable_roles, self.stored, self._hold)


def load(source: ConfigurationFile, force_reload: bool = False) -> Dict[str, Any]:
    """The effective configuration from the current authority."""
    stored = source._database_configuration
    return load_managed(source, force_reload) if stored is None else stored.load(force_reload)


def current(source: ConfigurationFile) -> Snapshot:
    """The configuration as it is now, for the checks before S3 requests.

    It shares its content with the cache, so it is only for reading: no copy is made. The stored
    generation, or the whole content of the managed file, is compared on every call; only a
    difference costs a reload.
    """
    stored = source._database_configuration
    return _current_managed(source) if stored is None else stored.current()


def _current_managed(source: ConfigurationFile) -> Snapshot:
    authority = Authority("managed", source._config_revision)
    managed = source._managed
    try:
        with open(source.CONFIG_FILE, "rb") as stream:
            content = stream.read(document.MAX_INTERCHANGE_BYTES + 1)
    except OSError:
        content = None
    if managed is None or managed.content != content:
        return load_managed(source, force_reload=True)
    return _managed_snapshot(source, managed, authority)


def in_use(source: ConfigurationFile, authority: Authority) -> bool:
    """Whether `authority` is what this process loaded last. Reads memory only and takes no lock."""
    stored = source._database_configuration
    return authority == (Authority("managed", source._config_revision) if stored is None else stored.installed)


def own_roles(source: ConfigurationFile) -> list[dict]:
    """The roles of the current authority itself, without the environment roles. Only for reading."""
    stored = source._database_configuration
    if stored is not None:
        return stored.own_roles()
    load_managed(source, force_reload=True)
    managed = source._managed
    return [] if managed is None else managed.config["roles"]


# --- The managed file ------------------------------------------------------------------------


@dataclass(frozen=True, eq=False)
class ManagedFile:
    """One loaded version of the managed file."""

    # Complete schema-2 settings with resolved references, so they hold secrets.
    config: dict = field(repr=False)
    content: bytes = field(repr=False)
    identity: tuple


def _managed_identity(path: Path) -> tuple:
    """What tells one version of the file from the next, also when a ConfigMap moves its symlink."""
    try:
        return os.path.realpath(path), *file_identity(os.stat(path))
    except OSError as error:
        raise document.ConfigUnavailable(f"the configuration file can't be read ({os_problem(error)})") from None


def load_managed(source: ConfigurationFile, force_reload: bool = False) -> Dict[str, Any]:
    """The settings of the managed file, read again when the file was replaced. Never writes to it.

    The file is authoritative as a whole: an omitted setting takes its default, in memory only. A
    missing or invalid file raises on every read, so no older permission outlives it; a corrected
    one is accepted without a restart.

    Concurrency: reloads are serialized by the configuration lock. The loaded version is swapped
    with one attribute assignment, after the settings are complete, so a reader without the lock
    sees the old settings or the new ones, never a half of each.
    """
    if not force_reload and (managed := source._managed) is not None:
        try:
            unchanged = managed.identity == _managed_identity(source.CONFIG_FILE)
        except document.ConfigUnavailable:
            unchanged = False
        if unchanged:
            return _effective(source)
    with access.role_grants_lock, source._config_lock:
        old = source._managed
        try:
            # Taken before the content: a replacement in between only costs one more reload.
            identity = _managed_identity(source.CONFIG_FILE)
            if not force_reload and old is not None and old.identity == identity:
                return _effective(source)  # another thread was faster
            content = _read_managed_content(source.CONFIG_FILE)
            config, _, notes = managed_settings(source, _parse_managed(content))
        except document.ConfigInvalid as error:
            if old is not None:
                # No decision made with the older settings may commit any more.
                source._managed = None
                source._config_revision += 1
                # The path is for the log only: the web and MCP answer with the reason alone.
                logger.error(
                    "The managed configuration file %s can't be used, so nothing that needs it works: %s",
                    source.CONFIG_FILE,
                    str(error),  # the log filter hides what an exception object says
                )
            raise
        for role in config["roles"]:
            if "allow_delete" in role and type(role["allow_delete"]) is not bool:
                logger.warning("Non-boolean allow_delete for role '%s'; deletion denied", role.get("name"))
        source._migrate_config(config)
        # `_effective` reads them in the opposite order, without a lock: a race can pair new content
        # with the old revision, which only costs a retry, never old content with the new revision.
        source._managed = ManagedFile(config, content, identity)
        if old is None or not document.same_json(config, old.config):
            source._config_revision += 1
            logger.info(
                "Managed configuration loaded revision=%d roles=%d", source._config_revision, len(config["roles"])
            )
            for note in notes:
                logger.warning("Managed configuration: %s", note)
        return _effective(source)


def _read_managed_content(path: Path) -> bytes:
    try:
        return read_operator_file(path)
    except OSError as error:
        raise document.ConfigUnavailable(f"the configuration file can't be read ({os_problem(error)})") from None
    except document.OperatorRefusal as error:
        raise document.ConfigUnavailable(error.reason) from None


def _parse_managed(content: bytes) -> document.Interchange:
    try:
        return document.parse_interchange(content)
    except document.DocumentError as error:
        raise document.ConfigInvalid(error.reason) from None


def managed_settings(
    source: ConfigurationFile, parsed: document.Interchange
) -> tuple[dict, tuple[tuple[str, str], ...], tuple[str, ...]]:
    """The checked settings of a managed file, the (role, field) of every resolved reference, and the
    notes on a 1.x file (`legacy_settings`)."""
    try:
        parsed = legacy_settings.carry_over(parsed, source)
        refuse_redacted(parsed)
        config, resolved = document.resolve_references(parsed.config, os.environ)
    except document.DocumentError as error:
        raise document.ConfigInvalid(error.reason) from None
    validate_file_settings(source, config, legacy=parsed.legacy)
    return config, resolved, parsed.notes


def check_managed_roles(source: ConfigurationFile) -> None:
    """What a managed file may not hold when ASM starts.

    StoredNameInvalid for a role name this database can't store. ValueError for unsafe or malformed
    encryption: an HTTP endpoint, certificate checks off, a wrong key length, two roles with one
    variable, an invalid value. A missing customer key is none of these: that role refuses its
    requests. Any other invalid content isn't reported here: it answers with its reason until it is fixed.
    """
    try:
        parsed = _parse_managed(_read_managed_content(source.CONFIG_FILE))
        config, _ = document.resolve_references(parsed.config, os.environ)
    except (document.ConfigInvalid, document.DocumentError):
        return
    _check_role_names(config["roles"])
    source.check_roles_encryption(config["roles"])


def managed_file_usable(source: ConfigurationFile) -> bool:
    """Whether ASM can run with the configured file as it is now."""
    try:
        managed_settings(source, _parse_managed(_read_managed_content(source.CONFIG_FILE)))
    except document.ConfigInvalid:
        return False
    return True


def _check_role_names(roles: list) -> None:
    for role in roles:
        name = role.get("name")
        if isinstance(name, str) and (problem := access.stored_name_problem(name)):
            raise document.StoredNameInvalid(f"Role name {problem}")


def validate_file_settings(source: ConfigurationFile, config: Dict[str, Any], *, legacy: bool) -> None:
    """What makes the content of a configuration file usable as a whole; normalizes its settings.

    `legacy`: they are from a 1.x file and already the ones 1.8 worked with (`legacy_settings`).
    An incomplete role is usable content: only that role refuses its requests.
    """
    try:
        access.oidc_settings(config)
        access.mcp_oauth_settings(config)
        if not legacy:
            document.normalize_file_settings(config, source)
        document.check_env_role_conflicts(config, source.env_bootstrap())
        _check_role_names(config.get("roles", []))
        document.normalize_allowed_buckets(config.get("roles", []))
        source.check_roles_encryption(config.get("roles", []))
    except ValueError as error:
        raise document.ConfigInvalid(str(error)) from None


def _effective(source: ConfigurationFile) -> Snapshot:
    """A private copy of the loaded managed settings."""
    authority = Authority("managed", source._config_revision)  # before the settings, see `load_managed`
    managed = source._managed
    if managed is None:
        raise document.ConfigUnavailable("the configuration file became unusable")
    return deepcopy(_managed_snapshot(source, managed, authority))


def _managed_snapshot(source: ConfigurationFile, managed: ManagedFile, authority: Authority) -> Snapshot:
    """The settings with the environment roles overlaid, not copied."""

    def check(seen: Authority, _session: Session) -> None:
        # In memory only: reading the file here would take the configuration lock under the writer.
        if source._config_revision != seen.value:
            raise access.ConfigurationChanged

    @contextmanager
    def hold(seen: Authority) -> Iterator[None]:
        with source._config_lock:
            try:
                now = _current_managed(source).authority
            except document.ConfigInvalid:
                now = None  # the next attempt reads the file again and says what is wrong with it
            if now != seen:
                raise access.ConfigurationChanged
            yield

    config = document.with_env_roles(managed.config, source.env_bootstrap())
    return Snapshot(config, authority, check, hold=hold)


def redacted_export(source: ConfigurationFile) -> str:
    """The settings as a schema-2 document without environment roles, secrets or protection data."""
    if (stored := source._database_configuration) is not None:
        return stored.redacted_export()
    load_managed(source, force_reload=True)  # refuses an unusable file
    # As written: a reference to the environment is shown, not what it stands for.
    parsed = _parse_managed(_read_managed_content(source.CONFIG_FILE))
    return _redacted_text(source, legacy_settings.carry_over_if_usable(parsed, source).config)


def _redacted_text(source: ConfigurationFile, config: dict) -> str:
    """The one redacted export, for the web download and the console. A damaged role doesn't block it."""
    config = _without_env_names(source, config)
    roles = [
        {**document.editable_role(role), **{key: role[key] for key in document.ROLE_SECRET_FIELDS if key in role}}
        for role in config["roles"]
    ]
    return document.dump_interchange({**config, "roles": roles}, redacted=True)


def _without_env_names(source: ConfigurationFile, config: dict) -> dict:
    """Settings for an export. A role that an environment role hides would be refused when sent back."""
    env_names = source.env_role_names()
    roles = [role for role in config["roles"] if isinstance(role, dict) and role.get("name") not in env_names]
    return {**config, "roles": roles}


@contextmanager
def security_snapshot(source: ConfigurationFile):
    """Order config publication and callback commits under one immutable attempt."""
    with access.role_grants_lock, source._config_lock:
        yield deepcopy(source.load_config(force_reload=True))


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
    its own, which is what move jobs want. A managed file is never pinned: each load notices an
    edited file, so no revocation arrives late.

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
    # Store it as a new generation even when it equals the current document (key maintenance).
    always: bool = False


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


@dataclass(frozen=True, eq=False)
class _State:
    """What `app_config` holds. Only database mode has a document."""

    control: control_record.ControlRecord
    generation: int
    document: document.StoredDocument | None


_ROWS = select(AppConfig.id, AppConfig.generation, AppConfig.control, AppConfig.document).order_by(AppConfig.id)
# The same rows for a caller that reads through its own connection, at a revision of its own.
_ROWS_SQL = "SELECT id, generation, control, document FROM app_config ORDER BY id"


def _read_state(session: Session) -> _State:
    return _state_of(session.execute(_ROWS).all())


def _state_of(rows: Iterable, *, finishing: bool = False) -> _State:
    """Both rows, refused unless they fit together. `finishing`: for the downgrade that marked them."""
    rows = list(rows)
    if [row[0] for row in rows] not in ([0], [0, 1]):
        raise document.ConfigUnavailable("no configuration is stored")
    _, generation, control_text, _ = rows[0]
    try:
        control = control_record.parse(control_text)
        stored = document.parse_stored(rows[1][3]) if len(rows) == 2 else None
    except control_record.ControlInvalid as error:
        problem = f"control record: {error}"
    except document.DocumentError as error:
        problem = f"stored document: {error.reason}"
    else:
        if (control.mode == "database") is (stored is None):
            problem = "no configuration is stored" if stored is None else "the stored configuration is not active"
        elif control.downgrade_target is not None and not finishing:
            problem = "a schema downgrade did not finish"
        elif stored is not None and rows[1][1] != generation:
            problem = "the stored generations differ"
        else:
            return _State(control, generation, stored)
    raise document.ConfigUnavailable(problem)


def _read_stored(session: Session) -> _Stored:
    """The usable database configuration, read in one statement."""
    state = _read_state(session)
    if state.document is None:
        raise document.ConfigUnavailable("no configuration is stored")
    return _Stored(state.generation, state.document)


def _next_generation(current: int) -> int:
    if current >= _MAX_GENERATION:
        raise document.DocumentError("CONFIG_SAVE_FAILED", "the configuration generation is exhausted")
    return current + 1


@dataclass
class _Writer:
    """An open writer transaction. `written` is set just before the first row changes."""

    session: Session
    written: bool = False


class DatabaseConfiguration:
    """The configuration stored in `app_config`: read, cached and published here only.

    `clear_clients` runs whenever another generation takes over.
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
        return _redacted_text(self._source, self._load(force_reload=True).document.config)

    def own_roles(self) -> list[dict]:
        return _named_roles(self._load(force_reload=True).document)

    def keeps_private_endpoints(self) -> bool:
        """Whether the stored exception for private storage endpoints is present and valid."""
        # From memory while there is something: every S3 client asks, and another generation replaces them all.
        return (self._current or self._load(force_reload=False)).state.endpoint_exception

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
            logger.error("The stored configuration was refused: %s", str(error))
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
            logger.error("The configuration key can't be used: %s", str(error))
            return None

    def _open(self, stored: _Stored) -> _Loaded:
        opened = _with_customer_keys(self._source, protection.open_document(stored.document, self._key_ring()))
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
            document.roles_exposing_credentials(_without_env_names(self._source, stored.document.config)["roles"]),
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
            opened = _with_customer_keys(self._source, protection.open_document(stored, ring))
            candidate = document.prepare_web_publication(
                new,
                stored.config,
                self._source,
                unavailable={role.name for role in opened.roles if role.unavailable and role.name is not None},
                locked=protection.web_locked_roles(stored, opened),
                compatible=opened.endpoint_exception == "valid",
            )
            if protection.needs_key(candidate, stored):
                ring = self._ring_for_new_values(stored, ring)
            return Change(
                protection.protect_update(dict(candidate), stored, ring), tuple(candidate.removed_mapping_rules)
            )

        try:
            return self.publish(
                prepare,
                expected_generation=expected_generation,
                updated_by=f"user:{int(actor['id'])}",
                check_writer=lambda session: access.require_current_admin(session, actor),
            )
        except (document.DocumentError, document.ConfigInvalid, document.ConfigUpdateError, access.AccessDenied):
            raise
        except Exception as error:
            # A defect of ASM. Its text may quote the settings, so the log gets the place only.
            at = traceback.extract_tb(error.__traceback__)[-1]
            logger.error("The configuration could not be saved (%s in %s:%s)", type(error).__name__, at.name, at.lineno)
            raise document.DocumentError("CONFIG_SAVE_FAILED", "an unexpected error") from None

    def publish(
        self,
        prepare: Callable[[document.StoredDocument, protection.KeyRing | None], Change],
        *,
        expected_generation: int | None,
        updated_by: str,
        check_writer: Callable[[Session], object],
    ) -> Publication:
        """Store one change with its grants, or nothing. `expected_generation=None` takes any generation.

        Names that the change adds or removes lose their grants and explicit defaults, removed
        ones also their SSO mapping references, whoever prepared it.

        Raises ConfigConflict when another generation is stored, whatever `check_writer` and
        `prepare` raise, and DocumentError `CONFIG_SAVE_FAILED` when the database refuses. A
        change that stores the same document keeps the generation.
        """
        with access.role_grants_lock, self._source._config_lock:
            with self._writing() as writer:
                session = writer.session
                stored = _read_stored(session)
                if expected_generation is not None and stored.generation != expected_generation:
                    logger.info(
                        "Configuration conflict expected=%d current=%d by=%s",
                        expected_generation,
                        stored.generation,
                        updated_by,
                    )
                    raise document.ConfigConflict(stored.generation)
                check_writer(session)
                change = prepare(stored.document, self._key_ring())
                added, removed = self._role_name_changes(change.document, stored.document)
                change = _without_role_references(change, removed)
                if not change.always and _same_document(change.document, stored.document):
                    return Publication(stored.generation, False, deepcopy(self._snapshot(self._open(stored))))
                generation = _next_generation(stored.generation)
                # Opened before it is stored: what can't be loaded again is never committed.
                loaded = self._open(_Stored(generation, change.document))
                pruned = access.prune_role_grants_in_transaction(session, added | removed)
                writer.written = True
                _write(session, stored.generation, generation, change.document, updated_by)
            self._activate(loaded)
        _log_pruned(pruned)
        logger.info(
            "Configuration published mode=database generation=%d by=%s fields=%s roles=%d added=%d removed=%d",
            generation,
            updated_by,
            _changed_settings(self._source, change.document.config, stored.document.config),
            len(change.document.config["roles"]),
            len(added),
            len(removed),
        )
        return Publication(generation, True, deepcopy(self._snapshot(loaded)), change.removed_mapping_rules)

    # Startup (`bootstrap`): the first configuration of this database, and its retired source.

    def read_state(self) -> _State:
        """Both rows, or ConfigUnavailable when they don't fit together or can't be read."""
        try:
            with database.session_scope() as session:
                return _read_state(session)
        except (SQLAlchemyError, database.DatabaseError):
            raise document.ConfigUnavailable("the database can't be read") from None

    def initialize(self, stored: document.StoredDocument | None, origin_file: dict | None = None) -> bool:
        """Record the first authority: `stored` as generation 1, or managed mode without a document.

        `origin_file` is what the control record remembers about the adopted file.

        Grants stay as they are: every name keeps the users it already has. False, with nothing
        changed, when another process was faster.
        """
        with self._writing() as writer:
            session = writer.session
            state = _read_state(session)
            if state.control.mode != "uninitialized":
                return False
            generation = _next_generation(state.generation)
            stamp = {"generation": generation, "updated_at": datetime.now(UTC), "updated_by": _BOOTSTRAP}
            if stored is not None:
                self._open(_Stored(generation, stored))  # what can't be loaded again is never committed
            writer.written = True
            if stored is not None:
                text = document.dump_stored(stored)
                session.execute(
                    insert(AppConfig).values(id=1, document=text, schema_version=document.SCHEMA_VERSION, **stamp)
                )
            control = replace(state.control, mode="managed" if stored is None else "database", source=origin_file)
            session.execute(update(AppConfig).where(AppConfig.id == 0).values(control=control.dump(), **stamp))
        logger.info(
            "Configuration initialized mode=%s generation=%d origin=%s", control.mode, generation, control.origin
        )
        return True

    def record_source(self, seen: dict, source: dict | None) -> None:
        """Remember what became of the adopted file. Not a change of the configuration."""
        if seen == source:
            return
        with self._writing() as writer:
            state = _read_state(writer.session)
            if state.control.source != seen:
                return
            writer.written = True
            control = replace(state.control, source=source)
            writer.session.execute(update(AppConfig).where(AppConfig.id == 0).values(control=control.dump()))

    @contextmanager
    def _writing(self) -> Iterator[_Writer]:
        """The writer transaction of every change here, under the publication locks."""
        with access.role_grants_lock, self._source._config_lock:
            writer = None
            try:
                with database.session_scope() as session:
                    database.begin_write(session)
                    writer = _Writer(session)
                    yield writer
            except BaseException as error:
                if writer is not None and writer.written:
                    # The commit may have succeeded with its answer lost: the stored row decides.
                    self._forget()
                if not isinstance(error, (SQLAlchemyError, database.DatabaseError)):
                    raise
                # Driver errors quote the statement and its parameters.
                logger.error("The configuration could not be stored (%s)", type(error).__name__)
                raise document.DocumentError("CONFIG_SAVE_FAILED", "the database refused the change") from None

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


def imported_file(source: ConfigurationFile, control: control_record.ControlRecord) -> Path:
    """The file the first configuration was imported from."""
    return source.LEGACY_CONFIG_FILE if control.from_package else source.CONFIG_FILE


def _with_customer_keys(source: ConfigurationFile, opened: protection.OpenedDocument) -> protection.OpenedDocument:
    """An SSE-C role works only while its key is there. Without it, only that role is unavailable."""

    def check(role: protection.OpenedRole) -> protection.OpenedRole:
        if role.role is None or (problem := source.customer_key_problem(role.role)) is None:
            return role
        return replace(role, role=None, unavailable="ROLE_CONFIGURATION_INVALID", reason=problem)

    return replace(opened, roles=tuple(check(role) for role in opened.roles))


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


def _changed_settings(source: ConfigurationFile, new: dict, old: dict) -> list[str]:
    """What works differently now: writing down the default of an omitted setting is no change."""

    def effective(config: dict) -> dict:
        result = {"disable_deletion": False, "auth": {}, **config}
        source._migrate_config(result)  # adds keys, changes no value
        return result

    return _changed_fields(effective(new), effective(old))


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


# --- The operator's console ------------------------------------------------------------------

_CONSOLE = "console"
_BOOTSTRAP = "bootstrap"
MANAGED_SOURCE_REQUIRED = "Managed mode requires a readable configuration file."


def settable_paths() -> tuple[str, ...]:
    """The paths `asm config set` accepts: some of the settings only the operator may change."""
    names = sorted(access.mcp_oauth_setting_names())
    return ("/mcp_oauth", *(f"/mcp_oauth/{name}" for name in names), "/auth/oidc/email_linking")


def _read_named_file(path: Path, *, max_bytes: int = document.MAX_INTERCHANGE_BYTES, label: str | None = None) -> bytes:
    try:
        return read_operator_file(path, max_bytes=max_bytes)
    except OSError as error:
        raise document.OperatorRefusal(
            "CONFIG_UNAVAILABLE", f"Cannot read {label or path} ({os_problem(error)})."
        ) from None


def refuse_existing_output(path: Path) -> None:
    if os.path.lexists(path):
        raise document.OperatorRefusal("CONFIG_INVALID", "The output file already exists. Choose a new file.")


def write_output(path: Path, text: str) -> None:
    """A new private file (0600), written and fsynced before it gets its name. Never replaces one."""
    refuse_existing_output(path)
    try:
        created = create_secret_file(path, text)
    except OSError as error:
        raise document.OperatorRefusal("CONFIG_SAVE_FAILED", f"Cannot write {path} ({os_problem(error)}).") from None
    if not created:
        refuse_existing_output(path)


@dataclass(frozen=True, eq=False)
class Export:
    """The text of an export and what the operator must know about it, by name only."""

    text: str = field(repr=False)
    generation: int
    # (role, field) of every credential the text holds, and of those read from the environment.
    secrets: tuple[tuple[str, str], ...] = ()
    resolved: tuple[tuple[str, str], ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, eq=False)
class Review:
    """What a change does, by name only: nothing here is a secret, a value or a document."""

    generation: int
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    # role -> (users who lose their grant, users who lose their default role)
    access: dict[str, tuple[int, int]] = field(default_factory=dict)
    settings: tuple[str, ...] = ()
    operator_settings: tuple[str, ...] = ()
    # (role, field, "kept" | "changed" | "removed")
    secrets: tuple[tuple[str, str, str], ...] = ()
    # (role, endpoint to approve) of every SSE-C role that waits for the operator.
    unapproved: tuple[tuple[str, str], ...] = ()
    endpoint_policy: str = ""
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, eq=False)
class Proposal:
    """A checked change that nothing has written yet; `Console.commit` publishes it."""

    review: Review
    # None: an unconditional apply.
    expected_generation: int | None
    prepare: Callable[[document.StoredDocument, protection.KeyRing | None], Change] = field(repr=False)
    # What an approval covers, as (label, value).
    connection: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, eq=False)
class KeyWork:
    """What `rekey` or `recover` does, by name only."""

    generation: int
    unreadable: tuple[tuple[str, str], ...]
    approvals: tuple[str, ...]
    endpoint_exception: bool
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, eq=False)
class ModeSwitch:
    """A checked mode switch that nothing has written yet; `Console.switch_mode` performs it."""

    mode: str
    review: Review
    # The managed file as reviewed: the new authority, or what decides which names lose their grants.
    managed: document.Interchange = field(repr=False)
    # For database mode: the document to store, and the role names that lose their grants.
    prepare: Callable[[protection.KeyRing | None], tuple[Change, set[str]]] | None = field(default=None, repr=False)


# Gives the ring that protects a new value: the real one, or a trial one while only planning.
_NewRing = Callable[[document.StoredDocument, protection.KeyRing | None], protection.KeyRing]
_Prepare = Callable[[document.StoredDocument, protection.KeyRing | None, _NewRing], Change]


_NOT_STARTED = (
    "No configuration is recorded yet: ASM records one when it starts. Start ASM once, then run the command again. "
    "Nothing was changed."
)


class Console:
    """What `asm config` does. The command line parses, asks and prints; every rule is here.

    Live commands go through `DatabaseConfiguration.publish`, like a web save; a running server
    notices the new generation by itself. Nothing here prints, and no result holds a secret except
    the text of an `Export`.
    """

    def __init__(self, source: ConfigurationFile, key_source: protection.KeySource) -> None:
        self._source = source
        self._key_source = key_source
        self._authority = DatabaseConfiguration(source, key_source, lambda: None)

    # Reading.

    def _state(self) -> _State:
        try:
            database.get_engine(existing=True)
            with database.session_scope() as session:
                state = _read_state(session)
        except (SQLAlchemyError, database.DatabaseError):
            raise document.ConfigUnavailable("the database can't be read") from None
        self._source.follow_source(state.control)
        return state

    def _database_state(self, expected_generation: int | None = None) -> tuple[_State, document.StoredDocument]:
        """The stored configuration a command changes; refused in every other mode."""
        state = self._state()
        if state.document is None:
            if state.control.mode == "managed":
                raise document.OperatorRefusal(
                    "CONFIG_MANAGED",
                    "Configuration is managed by the operator's file. Change that file to update settings.",
                )
            raise document.OperatorRefusal("CONFIG_UNINITIALIZED", _NOT_STARTED)
        _require_generation(state, expected_generation)
        return state, state.document

    def _ring(self) -> protection.KeyRing | None:
        """The configured key for a command that depends on it: a source that can't be used is an error."""
        try:
            return protection.read_key_ring(self._key_source)
        except protection.KeySourceError as error:
            raise document.OperatorRefusal(
                "CONFIG_KEY_UNAVAILABLE", f"The configuration key can't be used. {error}."
            ) from None

    def _configured_file(self, mode: str = "managed") -> document.Interchange:
        """The file the deployment selects: the authority of managed mode, or what the first start will import."""
        try:
            content = read_operator_file(self._source.CONFIG_FILE)
        except OSError:
            raise document.OperatorRefusal(
                "CONFIG_UNAVAILABLE",
                MANAGED_SOURCE_REQUIRED if mode == "managed" else "The configuration file cannot be read.",
            ) from None
        return document.parse_interchange(content)

    def _managed_settings(
        self, parsed: document.Interchange
    ) -> tuple[dict, tuple[tuple[str, str], ...], tuple[str, ...]]:
        """A managed file's settings with resolved references, refused unless every role could be used."""
        config, resolved, notes = managed_settings(self._source, parsed)
        for role, problem in zip(config["roles"], document.stored_role_problems(config["roles"])):
            if problem := problem or document.role_settings_problem(role):
                raise document.ConfigInvalid(f"role '{role.get('name')}': {problem}")
        return config, resolved, notes

    def _with_defaults(self, config: dict) -> dict:
        result = deepcopy(config)
        self._source._migrate_config(result)
        return result

    def read(self, path: Path, *, legacy: bool | None = None) -> document.Interchange:
        """An operator's file. `legacy` is the operator's word for a 1.x file; None accepts both forms."""
        parsed = document.parse_interchange(_read_named_file(path))
        if legacy is not None and parsed.legacy is not legacy:
            raise document.OperatorRefusal(
                "CONFIG_VERSION_REQUIRED",
                "This file has no schema_version, so it is read as an ASM 1.x configuration: an empty bucket "
                "list means all buckets. Pass --legacy to confirm that."
                if parsed.legacy
                else "This file has a schema_version. Run the command without --legacy.",
            )
        return legacy_settings.carry_over(parsed, self._source)

    # Status.

    def status(self) -> dict[str, Any]:
        """Everything an operator checks, ready for JSON. Writes nothing."""
        state = self._state()
        mode = state.control.mode
        result: dict[str, Any] = {
            "mode": mode,
            # Text as in the API: it can exceed what JSON readers hold exactly in a number.
            "generation": str(state.generation),
            "key": {"state": "not-needed", "source": None},
            "unavailable_roles": [],
            "sse_roles": [],
            "warnings": [],
        }
        opened = None
        if state.document is not None:
            opened = self._add_roles(state.document, result)
        elif mode == "managed":
            try:
                config, _, notes = self._managed_settings(self._configured_file())
                result["warnings"] += notes
                result["sse_roles"] = [
                    _sse_role(role, approved=None) for role in config["roles"] if role.get("sse_type") == "SSE-C"
                ]
            except (document.ConfigInvalid, document.DocumentError) as error:
                result["warnings"].append(f"The managed file can't be used: {error}")
        result["endpoint_policy"] = self._endpoint_policy(state.control, opened)
        if opened is not None and opened.endpoint_exception == "invalid":
            result["warnings"].append(
                "The retained access to private storage endpoints can't be verified, so only public ones are allowed."
            )
        if (state.control.source or {}).get("retirement") in ("pending", "retained"):
            result["warnings"].append(
                "Configuration was imported, but the original plaintext file could not be retired. It is no longer "
                "the configuration authority."
            )
        elif mode == "database" and self._source.CONFIG_FILE.exists():
            result["warnings"].append(f"{self._source.CONFIG_FILE} is ignored: the database holds the configuration.")
        if mode == "database":
            result["warnings"] += [
                f"{PLAINTEXT_LEFT} File: {path}"
                for path in plaintext_leftovers(imported_file(self._source, state.control))
            ]
        return result

    def _add_roles(self, stored: document.StoredDocument, result: dict) -> protection.OpenedDocument:
        ring = None
        try:
            ring = protection.read_key_ring(self._key_source)
        except protection.KeySourceError as error:
            result["warnings"].append(f"The configuration key can't be used. {error}.")
        opened = protection.open_document(stored, ring)
        result["key"] = {"state": opened.key_state, "source": self._key_source.name}
        result["warnings"] += key_warnings(stored, opened.key_state, self._key_source)
        opened = _with_customer_keys(self._source, opened)
        for role, checked in zip(stored.config["roles"], opened.roles, strict=True):
            if checked.unavailable is not None:
                result["unavailable_roles"].append(
                    {"role": checked.name, "code": checked.unavailable, "reason": checked.reason}
                )
            if checked.name is not None and role.get("sse_type") == "SSE-C":
                result["sse_roles"].append(_sse_role(role, approved=checked.approved))
        return opened

    def _endpoint_policy(
        self, control: control_record.ControlRecord, opened: protection.OpenedDocument | None
    ) -> dict[str, Any]:
        """The effective storage endpoint policy, and the compatibility this installation retains."""
        if opened is not None:
            retained = opened.endpoint_exception
        else:
            retained = "none" if control.origin == control_record.FRESH else "valid"
        if os.getenv("ASM_ALLOWED_STORAGE_ORIGINS"):
            try:
                origins = self._source.storage_endpoint_policy().origins or frozenset()
            except ValueError as error:
                raise document.OperatorRefusal("CONFIG_INVALID", str(error)) from None
            effective, source, allowed = "strict", "ASM_ALLOWED_STORAGE_ORIGINS", sorted(map(str, origins))
        elif retained == "valid":
            effective, source, allowed = "compatible", "upgrade", []
        else:
            effective, source, allowed = "strict", "default", []
        return {
            "effective": effective,
            "source": source,
            "allowed_origins": allowed,
            "retained_compatibility": retained,
        }

    # Exports.

    def export(self, *, include_secrets: bool = False, resolve_references: bool = False) -> Export:
        """The current configuration as a schema-2 file. Without secrets unless asked for them."""
        state = self._state()
        resolved: tuple[tuple[str, str], ...] = ()
        if state.document is None:
            config = legacy_settings.carry_over_if_usable(
                self._configured_file(state.control.mode), self._source
            ).config
            if resolve_references and state.control.mode == "managed":
                config, resolved = document.resolve_references(config, os.environ)
        elif include_secrets:
            config, unreadable = protection.open_settings(state.document, self._ring())
            if unreadable:
                raise document.OperatorRefusal(
                    "ROLE_CREDENTIAL_UNAVAILABLE",
                    f"These credentials could not be read: {_field_names(unreadable)}. Restore the configuration "
                    "key, or enter them again, before a full export.",
                )
        else:
            config = state.document.config
        config = _without_env_names(self._source, config)
        if include_secrets:
            text = document.dump_interchange(config, redacted=False)
            return Export(text, state.generation, document.secret_fields(config), resolved)
        warnings = tuple(
            f"role '{name}': its endpoint URL contains credentials, a query or a fragment, and the export "
            "keeps it as stored. Treat the file as a secret and correct the endpoint."
            for name in document.roles_exposing_credentials(config["roles"])
        )
        text = _redacted_text(self._source, config)
        return Export(text, state.generation, resolved=resolved, warnings=warnings)

    def rollback_export(self) -> Export:
        """The complete configuration as the config.json ASM 1.8 reads, secrets in plain text."""
        state = self._state()
        config, resolved = self._rollback_settings(state)
        opened = None if state.document is None else protection.open_document(state.document, self._ring())
        policy = self._endpoint_policy(state.control, opened)
        warnings: tuple[str, ...] = ()
        if policy["effective"] == "strict":
            origins = ",".join(policy["allowed_origins"]) or "none"
            warnings = (
                "ASM 1.8 allows storage on private addresses unless its environment forbids it. To keep them refused, "
                f"start it with ASM_ALLOWED_STORAGE_ORIGINS={origins}",
            )
        secrets = document.secret_fields(config)
        return Export(document.dump_rollback(config), state.generation, secrets, resolved, warnings)

    def _rollback_settings(self, state: _State) -> tuple[dict, tuple[tuple[str, str], ...]]:
        resolved: tuple[tuple[str, str], ...] = ()
        if state.document is not None:
            config = self._usable_settings(state.document)
        elif state.control.mode == "managed":
            config, resolved, _ = self._managed_settings(self._configured_file())
        else:
            raise document.OperatorRefusal(
                "CONFIG_UNINITIALIZED",
                "No configuration is recorded yet, and ASM 1.8 reads the same config.json. There is nothing to prepare.",
            )
        try:
            # 1.8 stops at startup on what this refuses.
            self._source.check_roles_encryption(config["roles"])
        except ValueError as error:
            raise document.OperatorRefusal("ROLE_CONFIGURATION_INVALID", str(error)) from None
        return document.rollback_document(config), resolved

    def _usable_settings(self, stored: document.StoredDocument) -> dict:
        opened = protection.open_document(stored, self._ring())
        waiting = "ROLE_OPERATOR_APPROVAL_REQUIRED"
        broken = [role for role in opened.roles if role.unavailable not in (None, waiting)]
        if broken:
            listed = "\n".join(f"{role.name or 'a role without a name'}: {role.reason}" for role in broken)
            raise document.OperatorRefusal(
                "ROLE_CONFIGURATION_INVALID", f"These roles can't be used. Repair or remove them first.\n{listed}"
            )
        unapproved = [str(role.name) for role in opened.roles if role.unavailable == waiting]
        if unapproved:
            raise document.OperatorRefusal(
                waiting,
                "Rollback requires every SSE-C role to have a valid approval. Approve or remove the listed "
                f"roles.\nRoles: {', '.join(unapproved)}",
            )
        return {**deepcopy(stored.config), "roles": [role.role for role in opened.roles]}

    def require_rollback_export(
        self, query: Callable[[str], Iterable], path: Path, *, expected_generation: int | None = None
    ) -> None:
        """Refuse a downgrade unless the file holds exactly what the database holds now.

        `query` reads through the connection of the downgrade, also when an earlier attempt has
        already marked the table or moved the revision.
        """
        state = _state_of(query(_ROWS_SQL), finishing=True)
        self._source.follow_source(state.control)
        _require_generation(state, expected_generation)
        config, _ = self._rollback_settings(state)
        limit = document.MAX_STORED_BYTES
        exported = document.parse_json(_read_named_file(path, max_bytes=limit), max_bytes=limit)
        if not document.same_json(exported, config):
            raise document.OperatorRefusal(
                "CONFIG_CONFLICT",
                "The selected file does not match the current ASM 1.8 configuration export. Export again before "
                "downgrade.",
            )
        logger.info("Configuration downgrade checked mode=%s generation=%d", state.control.mode, state.generation)

    # Live changes.

    def validate_managed(self, path: Path, *, legacy: bool) -> tuple[str, ...]:
        """Check a file as the managed source; returns the notes on a 1.x file."""
        _, _, notes = self._managed_settings(self.read(path, legacy=True if legacy else None))
        return notes

    def validate(self, path: Path, *, legacy: bool, compare: bool) -> Review:
        """Check a file as `apply` would. Writes nothing.

        `compare`: the database is ready, so a stored configuration may lend its secrets.
        """
        parsed = self.read(path, legacy=legacy)
        state = self._state() if compare else None
        stored = state is not None and state.document is not None
        if not stored:
            # What the first start would do with the file.
            origin = control_record.FRESH if state is None else state.control.origin
            state = _State(control_record.ControlRecord("database", origin), 0, document.StoredDocument({"roles": []}))
            prepare = self._replacement(parsed, compatible=origin != control_record.FRESH)
        else:
            prepare = self._replacement(parsed)
        return self._propose(state, prepare, None, parsed=parsed, count_access=stored).review

    def propose_apply(
        self, path: Path, *, legacy: bool, expected_generation: int | None, strict_endpoints: bool = False
    ) -> Proposal:
        """Replace the whole configuration with a file. `expected_generation=None` is an unconditional apply."""
        parsed = self.read(path, legacy=legacy)
        state, _ = self._database_state(expected_generation)
        prepare = self._replacement(parsed, strict_endpoints=strict_endpoints)
        return self._propose(state, prepare, expected_generation, parsed=parsed)

    def propose_set(self, path: str, value: Path | bytes, *, expected_generation: int | None = None) -> Proposal:
        """Replace one operator setting with the JSON in a file (or given); the rest stays as it is stored."""
        if path not in settable_paths():
            raise document.OperatorRefusal("CONFIG_INVALID", "This setting can't be changed with asm config set.")
        # Not named by its path: an operator may have typed the value itself there.
        raw = _read_named_file(value, label="the --value-json file") if isinstance(value, Path) else value
        parsed = document.parse_json(raw, max_bytes=document.MAX_INTERCHANGE_BYTES, require_object=False)
        document.refuse_references({"value": parsed})
        state, _ = self._database_state(expected_generation)

        def prepare(stored: document.StoredDocument, _ring: protection.KeyRing | None, _new: _NewRing) -> Change:
            config = document.replace_setting(stored.config, path, parsed)
            _check_operator_settings(config)
            return Change(replace(stored, config=config))

        return self._propose(state, prepare, state.generation)

    def propose_approval(self, name: str, endpoint: str, *, expected_generation: int | None = None) -> Proposal:
        """Approve the stored connection of one SSE-C role, as the proposal shows it."""
        state, stored = self._database_state(expected_generation)
        self._ring()

        def prepare(current: document.StoredDocument, ring: protection.KeyRing | None, new_ring: _NewRing) -> Change:
            return Change(protection.approve_sse_role(current, name, new_ring(current, ring), endpoint=endpoint))

        proposal = self._propose(state, prepare, state.generation)
        role = next(role for role in _named_roles(stored) if role["name"] == name)
        shown = ("region", "access_key_id", "role_arn", "profile_name", "use_ssl", "verify_ssl")
        return replace(
            proposal,
            connection=(
                ("role", name),
                ("type", str(role["type"])),
                (
                    "endpoint",
                    document.shown_endpoint(role) if role.get("endpoint_url") else "aws (no explicit endpoint)",
                ),
                *((key, str(role[key])) for key in shown if role.get(key) is not None),
                ("variable", str(role["sse_customer_key_env"])),
            ),
        )

    def commit(self, proposal: Proposal) -> Publication:
        return self._publish(proposal.prepare, proposal.expected_generation)

    def _publish(
        self,
        prepare: Callable[[document.StoredDocument, protection.KeyRing | None], Change],
        expected_generation: int | None,
    ) -> Publication:
        try:
            return self._authority.publish(
                prepare,
                expected_generation=expected_generation,
                updated_by=_CONSOLE,
                check_writer=lambda session: None,
            )
        except document.ConfigConflict as error:
            raise _console_conflict(error.current_generation) from None

    def _replacement(
        self,
        parsed: document.Interchange,
        *,
        strict_endpoints: bool = False,
        carry_unavailable: bool = True,
        compatible: bool | None = None,
    ) -> _Prepare:
        """Prepare a whole replacement. A stored role lends its secrets to the role of the same name.

        `compatible`: whether private endpoints need no explicit list; None asks the stored document.
        """
        # A 1.x file may hold settings under their older names.
        config = self._with_defaults(parsed.config) if parsed.legacy else parsed.config

        def prepare(stored: document.StoredDocument, ring: protection.KeyRing | None, new_ring: _NewRing) -> Change:
            opened = _with_customer_keys(self._source, protection.open_document(stored, ring))
            unavailable = {role.name for role in opened.roles if role.unavailable and role.name is not None}
            candidate = document.prepare_console_publication(
                config,
                stored.config,
                self._source,
                unavailable=unavailable if carry_unavailable else (),
                defaults=self._source._get_default_config(),
                compatible=not strict_endpoints
                and (opened.endpoint_exception == "valid" if compatible is None else compatible),
                carried=config if parsed.legacy else None,
            )
            _check_operator_settings(candidate)
            if protection.needs_key(candidate, stored):
                ring = new_ring(stored, ring)
            result = protection.protect_update(dict(candidate), stored, ring)
            if strict_endpoints:
                result = protection.remove_endpoint_exception(result)
            return Change(result, tuple(candidate.removed_mapping_rules))

        return prepare

    def _propose(
        self,
        state: _State,
        prepare: _Prepare,
        expected_generation: int | None,
        *,
        parsed: document.Interchange | None = None,
        shown: document.StoredDocument | None = None,
        adopting: bool = False,
        count_access: bool = True,
    ) -> Proposal:
        """Run the change without writing anything, not even a key, and describe the result.

        `parsed`: the file it comes from, if any; the description says what is special about it.
        `shown` replaces the stored document in the description only. `adopting`: added names keep
        the grants they have. Without `count_access` the database isn't asked who loses a role.
        """
        assert state.document is not None  # noqa: S101
        ring = self._authority._key_ring()
        used = ring

        def trial_ring(stored: document.StoredDocument, current: protection.KeyRing | None) -> protection.KeyRing:
            nonlocal used
            if current is None and self._key_source.is_default and protection.key_state(stored, None) == "not-needed":
                current = protection.trial_ring()
            used = self._authority._ring_for_new_values(stored, current)
            return used

        change = prepare(state.document, ring, trial_ring)
        added, removed = self._authority._role_name_changes(change.document, state.document)
        result = _without_role_references(change, removed).document
        document.dump_stored(result)  # refuses what could not be stored
        opened = protection.open_document(result, used)
        before = replace(state, document=shown or state.document)
        review = self._review(before, result, opened, added, removed)
        if count_access:
            review = replace(review, access=_role_assignments(removed if adopting else added | removed))
        names = {role["name"]: role for role in _named_roles(result)}
        hidden_kms = () if parsed is None else parsed.hidden_kms_roles
        missing = [name for name in hidden_kms if name in names and names[name].get("sse_kms_key_id") in (None, "")]
        notes = () if parsed is None else parsed.notes
        notes += tuple(
            f"role '{name}': the export leaves out a KMS key ID, and this configuration has none for the role. "
            "The bucket's default key will be used."
            for name in missing
        )
        return Proposal(
            replace(review, warnings=review.warnings + notes),
            expected_generation,
            lambda stored, current: prepare(stored, current, self._authority._ring_for_new_values),
        )

    def _review(
        self,
        state: _State,
        new: document.StoredDocument,
        opened: protection.OpenedDocument,
        added: set[str],
        removed: set[str],
    ) -> Review:
        assert state.document is not None  # noqa: S101
        old_config = state.document.config
        old_roles = {role["name"]: role for role in _named_roles(state.document)}
        new_roles = {role["name"]: role for role in _named_roles(new)}
        secrets = []
        for name, role in sorted(new_roles.items()):
            for key in document.ROLE_SECRET_FIELDS:
                before, after = old_roles.get(name, {}).get(key), role.get(key)
                if after not in (None, ""):
                    secrets.append((name, key, "kept" if document.same_json(before, after) else "changed"))
                elif before not in (None, ""):
                    secrets.append((name, key, "removed"))
        waiting = "ROLE_OPERATOR_APPROVAL_REQUIRED"
        return Review(
            generation=state.generation,
            added=tuple(sorted(added)),
            removed=tuple(sorted(removed)),
            changed=tuple(
                name
                for name in sorted(old_roles.keys() & new_roles.keys())
                if not document.same_json(old_roles[name], new_roles[name])
            ),
            settings=tuple(
                key
                for key in _changed_settings(self._source, new.config, old_config)
                if key not in ("roles", *document.OPERATOR_KEYS)
            ),
            operator_settings=document.changed_operator_settings(new.config, old_config),
            secrets=tuple(secrets),
            unapproved=tuple(
                (role.name, document.shown_endpoint(new_roles[role.name]))
                for role in opened.roles
                if role.unavailable == waiting and role.name is not None
            ),
            endpoint_policy=self._endpoint_policy(state.control, opened)["effective"],
            warnings=tuple(
                f"role '{role.name}' can't be used: {role.reason}"
                for role in opened.roles
                if role.unavailable not in (None, waiting)
            ),
        )

    # Key maintenance, with ASM stopped.

    def plan_rekey(self) -> KeyWork:
        state, stored = self._database_state()
        return self._key_work(state, stored, protection.rekey(stored, self._ring()))

    def rekey(self, work: KeyWork) -> Publication:
        return self._maintain("rekey", work, protection.rekey)

    def plan_recovery(self) -> KeyWork:
        """Without any key yet, `recover` will generate the default one."""
        state, stored = self._database_state()
        return self._key_work(state, stored, protection.recover(stored, self._ring() or protection.trial_ring()))

    def recover(self, work: KeyWork) -> Publication:
        def action(stored: document.StoredDocument, ring: protection.KeyRing | None) -> protection.KeyMaintenance:
            return protection.recover(stored, ring or protection.create_default_key(self._key_source))

        return self._maintain("recover", work, action)

    def _key_work(self, state: _State, stored: document.StoredDocument, done: protection.KeyMaintenance) -> KeyWork:
        warnings = key_warnings(stored, protection.key_state(stored, self._ring()), self._key_source)
        return KeyWork(state.generation, done.unreadable, done.approvals, done.endpoint_exception, warnings)

    def _maintain(
        self,
        name: str,
        work: KeyWork,
        action: Callable[[document.StoredDocument, protection.KeyRing | None], protection.KeyMaintenance],
    ) -> Publication:
        def prepare(stored: document.StoredDocument, _ring: protection.KeyRing | None) -> Change:
            done = action(stored, self._ring())
            result = done.document
            if (done.unreadable, done.approvals, done.endpoint_exception) != (
                work.unreadable,
                work.approvals,
                work.endpoint_exception,
            ):
                raise document.OperatorRefusal(
                    "CONFIG_CONFLICT",
                    "The configuration key changed since you confirmed, so other credentials or approvals would be "
                    "affected. Nothing was changed. Run the command again.",
                )
            # Without any protected value there is nothing to renew, so no new generation either.
            return Change(result, always=result is not stored)

        try:
            publication = self._publish(prepare, work.generation)
        except protection.KeySourceError as error:
            raise document.OperatorRefusal("CONFIG_KEY_UNAVAILABLE", f"{error}.") from None
        if publication.changed:
            # What KeyWork lists: rekey keeps invalid approvals as they are, recover removes every approval.
            logger.info(
                "Configuration key maintenance action=%s generation=%d by=%s unreadable_credentials=%d "
                "approvals=%d private_endpoints=%d",
                name,
                publication.generation,
                _CONSOLE,
                len(work.unreadable),
                len(work.approvals),
                work.endpoint_exception,
            )
        return publication

    # Switching the authority, with ASM stopped.

    def plan_mode(self, mode: str, path: Path) -> ModeSwitch | None:
        """Check the file that becomes the configuration. None when the mode is already the recorded one."""
        state = self._state()
        if state.control.mode == "uninitialized":
            raise document.OperatorRefusal("CONFIG_UNINITIALIZED", _NOT_STARTED)
        if state.control.mode == mode:
            return None
        return self._plan_managed(state, path) if mode == "managed" else self._plan_database(state, path)

    def _plan_managed(self, state: _State, path: Path) -> ModeSwitch:
        """Grants stay as they are: from now on the file alone decides which of them count."""
        assert state.document is not None  # noqa: S101
        parsed = self._configured_file()
        configured = self._source.CONFIG_FILE
        if path.resolve() != configured.resolve():
            raise document.OperatorRefusal(
                "CONFIG_INVALID",
                f"Managed mode reads {configured}. Pass that file with --from, or set S3_FILE_MANAGER_CONFIG to the "
                "file you want first.",
            )
        config, _, notes = self._managed_settings(parsed)
        # Compared with opened secrets, so that an unchanged credential reads as kept.
        current, _ = protection.open_settings(state.document, self._authority._key_ring())
        before = document.StoredDocument(current)
        after = document.StoredDocument(self._with_defaults(config))
        old, new = ({role["name"] for role in _named_roles(item)} for item in (before, after))
        review = self._review(
            replace(state, document=before), after, protection.OpenedDocument("not-needed", (), "none"), set(), set()
        )
        policy = self._endpoint_policy(replace(state.control, mode="managed"), None)
        return ModeSwitch(
            "managed",
            replace(
                review,
                added=tuple(sorted(new - old)),
                removed=tuple(sorted(old - new)),
                endpoint_policy=policy["effective"],
                warnings=review.warnings + notes,
            ),
            parsed,
        )

    def _plan_database(self, state: _State, path: Path) -> ModeSwitch:
        """Only names the managed file has and the new one drops lose their grants.

        Unlike a publication, this adopts every name of the new file with the grants it still has:
        a managed file never pruned them.
        """
        parsed = self.read(path)
        document.refuse_references(parsed.config)
        refuse_redacted(parsed)
        managed = self._configured_file()
        shown = legacy_settings.carry_over_if_usable(managed, self._source)
        current = document.StoredDocument(self._with_defaults(shown.config))
        # Names only: nothing of the managed file is taken over, so every secret must be in the new one.
        known = sorted({role["name"] for role in _named_roles(current)})
        names = document.StoredDocument({"roles": [{"name": name} for name in known]})
        before = _State(replace(state.control, mode="database"), state.generation, names)
        prepare = self._replacement(parsed, carry_unavailable=False)
        proposal = self._propose(before, prepare, state.generation, parsed=parsed, shown=current, adopting=True)

        def build(ring: protection.KeyRing | None) -> tuple[Change, set[str]]:
            change = proposal.prepare(names, ring)
            _, removed = self._authority._role_name_changes(change.document, names)
            return _without_role_references(change, removed), removed

        return ModeSwitch("database", proposal.review, managed, build)

    def _require_managed_file(self, reviewed: document.Interchange) -> None:
        """The same content needs no second validation: it passed the first one."""
        current = self._configured_file()
        if (current.legacy, current.redacted) != (reviewed.legacy, reviewed.redacted) or not document.same_json(
            current.config, reviewed.config
        ):
            raise document.OperatorRefusal(
                "CONFIG_CONFLICT",
                "The managed configuration file changed since you confirmed. Nothing was changed. Run the command again.",
            )

    def switch_mode(self, switch: ModeSwitch) -> int:
        """Change the authority in one transaction; returns the new generation.

        Refused when the stored generation or the managed file is not the reviewed one any more.
        """
        pruned: dict[str, int] = {}
        with self._authority._writing() as writer:
            session = writer.session
            state = _read_state(session)
            _require_generation(state, switch.review.generation)
            self._require_managed_file(switch.managed)
            generation = _next_generation(state.generation)
            stamp = {"generation": generation, "updated_at": datetime.now(UTC), "updated_by": _CONSOLE}
            if switch.prepare is None:
                writer.written = True
                session.execute(delete(AppConfig).where(AppConfig.id == 1))
            else:
                change, pruned_names = switch.prepare(self._authority._key_ring())
                self._authority._open(_Stored(generation, change.document))
                pruned = access.prune_role_grants_in_transaction(session, pruned_names)
                writer.written = True
                text = document.dump_stored(change.document)
                session.execute(
                    insert(AppConfig).values(id=1, document=text, schema_version=document.SCHEMA_VERSION, **stamp)
                )
            # Where the first configuration came from says nothing about the new authority.
            control = replace(state.control, mode=switch.mode, source=None).dump()
            session.execute(update(AppConfig).where(AppConfig.id == 0).values(control=control, **stamp))
        _log_pruned(pruned)
        logger.info(
            "Configuration mode switched from=%s to=%s generation=%d by=%s",
            state.control.mode,
            switch.mode,
            generation,
            _CONSOLE,
        )
        return generation


def key_warnings(stored: document.StoredDocument, state: str, source: protection.KeySource) -> tuple[str, ...]:
    if state not in ("missing", "mismatch") or not protection.default_key_matches(stored, source):
        return ()
    return (
        f"{source.name} is set, but the key that fits is {protection.DEFAULT_KEY_FILE_NAME} in the "
        "data directory. Unset the variable, or point it at that key.",
    )


def check_copyable(query: Callable[[str], Iterable], key_source: protection.KeySource) -> tuple[str, ...]:
    """Refuse to copy a stored configuration that would not work in the copy; returns warnings.

    The copy keeps every envelope and approval as it is, so the target needs the same key: it must
    fit now. A role that can't be used on its own is copied unchanged and named in the warnings.
    """
    stored = _state_of(query(_ROWS_SQL)).document
    if stored is None:
        return ()
    ring, problem = None, ""
    try:
        ring = protection.read_key_ring(key_source)
    except protection.KeySourceError as error:
        problem = f" ({error})"
    opened = protection.open_document(stored, ring)
    if opened.key_state in ("missing", "mismatch"):
        raise document.OperatorRefusal(
            "CONFIG_KEY_UNAVAILABLE",
            "The configuration key is missing or does not match the source database, so its credentials could not "
            f"be read after the copy{problem}. Restore the matching key. If it is lost, run asm config recover first. "
            "Nothing was changed.",
        )
    return tuple(f"role '{role.name}' can't be used: {role.reason}" for role in opened.roles if role.unavailable)


def _sse_role(role: dict, *, approved: bool | None) -> dict[str, Any]:
    """`approved` is None for a managed role: its file is the operator's word, the database holds no approval."""
    return {
        "role": role["name"],
        "endpoint": document.shown_endpoint(role),
        "trust": "managed-file" if approved is None else "approval",
        "approved": approved,
    }


def _role_assignments(names: set[str]) -> dict[str, tuple[int, int]]:
    try:
        return access.count_role_assignments(names)
    except (SQLAlchemyError, database.DatabaseError):
        raise document.ConfigUnavailable("the database can't be read") from None


def refuse_redacted(parsed: document.Interchange) -> None:
    if parsed.redacted:
        raise document.OperatorRefusal(
            "CONFIG_INVALID",
            "This is a redacted export: it has no credentials. Use a complete file, or export again with "
            "--include-secrets.",
        )


def _check_operator_settings(config: dict) -> None:
    """The SSO and MCP OAuth blocks, checked against the environment of this deployment."""
    try:
        access.oidc_settings(config)
        access.mcp_oauth_settings(config)
    except ValueError as error:
        raise document.ConfigUpdateError(422, str(error)) from None


def _require_generation(state: _State, expected: int | None) -> None:
    if expected is not None and expected != state.generation:
        raise _console_conflict(state.generation)


def _console_conflict(generation: int) -> document.OperatorRefusal:
    return document.OperatorRefusal(
        "CONFIG_CONFLICT",
        f"The stored configuration is at generation {generation}, not at the one this command expects. Inspect it "
        "and run the command again. Nothing was changed.",
    )


def _field_names(fields: tuple[tuple[str, str], ...]) -> str:
    return ", ".join(f"{role}.{name}" for role, name in fields)


def _log_pruned(pruned: dict[str, int]) -> None:
    for name, count in pruned.items():
        logger.info("role_grants_pruned role=%s users=%s", name, count)
