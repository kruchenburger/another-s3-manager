"""Startup: which configuration is the authority, the one-time import of a 1.x file, its retirement.

The control row remembers the decision, so it is made once. Everything here may run again after an
interruption at any point: an initialized configuration is never imported over, and the imported
file is renamed only after its content is committed.

A refusal is an `OperatorRefusal` whose reason is the whole message; the caller exits.
"""

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from another_s3_manager import control_record
from another_s3_manager.configuration import document, legacy_settings, protection, source_file
from another_s3_manager.configuration.service import (
    MANAGED_SOURCE_REQUIRED,
    ConfigurationFile,
    DatabaseConfiguration,
    check_managed_roles,
    imported_file,
    managed_file_usable,
    refuse_redacted,
    validate_file_settings,
)

# The name operators already see for configuration messages.
logger = logging.getLogger("another_s3_manager.config")

MODE_VARIABLE = "ASM_CONFIG_MODE"
_MODES = ("auto", "database", "managed")
_ATTEMPTS = 3

_MODE_AMBIGUOUS = (
    "The configuration file is read-only, but this database uses database mode. Set ASM_CONFIG_MODE=database to "
    "ignore it, or stop ASM and switch to managed mode: asm config switch-mode managed --from {file}"
)
_MODE_MISMATCH = (
    "ASM_CONFIG_MODE={requested} differs from the recorded mode, {recorded}. Set ASM_CONFIG_MODE={recorded}. "
    "To really change the mode, stop ASM and run: asm config switch-mode {requested} --from {file}"
)


def requested_mode(environ: Mapping[str, str]) -> str:
    mode = environ.get(MODE_VARIABLE) or "auto"
    if mode not in _MODES:
        raise document.OperatorRefusal(
            "CONFIG_INVALID", f"{MODE_VARIABLE} must be {', '.join(_MODES[:-1])} or managed."
        )
    return mode


def choose_mode(requested: str, recorded: str, file: source_file.SourceFile) -> str:
    """The mode to run in."""
    if recorded == "uninitialized":
        if requested == "managed":
            if file.state in ("missing", "unreadable"):
                raise document.OperatorRefusal("CONFIG_UNAVAILABLE", f"{MANAGED_SOURCE_REQUIRED}\nFile: {file.path}")
            return "managed"
        if file.state == "unreadable":
            raise document.OperatorRefusal(
                "CONFIG_UNAVAILABLE",
                f"The configuration file {file.path} cannot be read ({file.problem}). Nothing was imported. "
                "Fix the file, then restart.",
            )
        return "managed" if requested == "auto" and file.state == "read-only" else "database"
    if requested not in ("auto", recorded):
        # Managed mode takes only the file the deployment names; database mode imports any.
        source = file.path if requested == "managed" else "FILE"
        raise document.OperatorRefusal(
            "CONFIG_INVALID", _MODE_MISMATCH.format(requested=requested, recorded=recorded, file=source)
        )
    if recorded == "database" and requested == "auto" and file.state == "read-only":
        raise document.OperatorRefusal("CONFIG_INVALID", _MODE_AMBIGUOUS.format(file=file.path))
    return recorded


def check(
    source: ConfigurationFile,
    key_source: protection.KeySource,
    requested: str,
    control: control_record.ControlRecord,
) -> None:
    """Refuse what would stop `activate`, before the schema is migrated and while 1.8 can still start.

    `control` is the recorded one, or the one the upgrade is going to record. The only thing this
    may leave behind is a generated configuration key, and the next attempt uses the same one.
    """
    file = source_file.inspect(source.CONFIG_FILE)
    if choose_mode(requested, control.mode, file) == "managed":
        try:
            check_managed_roles(source)
        except (document.StoredNameInvalid, ValueError) as error:
            raise document.OperatorRefusal(
                "CONFIG_INVALID", f"The managed configuration file {file.path}: {error}"
            ) from None
    elif control.mode == "database":
        _read_key_ring(key_source)
    else:
        _prepare_import(source, key_source, file, control.origin)


def activate(
    source: ConfigurationFile,
    stored: DatabaseConfiguration,
    key_source: protection.KeySource,
    requested: str,
    *,
    package: bool,
) -> control_record.ControlRecord:
    """The recorded authority, after recording one if this database has none yet.

    `package`: no file is at the configured path, and the one inside the package stands in for it.
    """
    for _ in range(_ATTEMPTS):
        control = stored.read_state().control
        source.follow_source(control)
        file = source_file.inspect(source.CONFIG_FILE)
        mode = choose_mode(requested, control.mode, file)
        if control.mode == "database":
            _read_key_ring(key_source)
        # An absent or broken file proves no move: the package file may only be away for a moment.
        if control.mode == "managed" and control.from_package and not package and managed_file_usable(source):
            _forget_package_file(stored, control)
        if control.mode != "uninitialized":
            return control
        # Either call changes nothing when another process is faster; the next round follows that one.
        if mode == "managed":
            stored.initialize(None, {"kind": control_record.PACKAGE_FILE} if package else None)
        else:
            _import(source, stored, key_source, file, control.origin, package=package)
    raise document.OperatorRefusal("CONFIG_UNAVAILABLE", "The configuration mode could not be recorded. Restart ASM.")


def _forget_package_file(stored: DatabaseConfiguration, control: control_record.ControlRecord) -> None:
    """The operator moved the file to the configured path, so from now on nothing else is followed."""
    try:
        stored.record_source(control.source, None)
    except document.DocumentError as error:
        logger.warning(
            "The moved configuration file could not be recorded; the next start tries again: %s", error.reason
        )


def _read_key_ring(key_source: protection.KeySource) -> protection.KeyRing | None:
    """A source that is selected but broken stops the start; a missing default key does not."""
    try:
        return protection.read_key_ring(key_source)
    except protection.KeySourceError as error:
        raise document.OperatorRefusal(
            "CONFIG_KEY_UNAVAILABLE", f"The configuration key can't be used. {error}."
        ) from None


def _read_import(source: ConfigurationFile, file: source_file.SourceFile) -> tuple[dict, str | None, tuple[str, ...]]:
    """The complete settings of the first configuration, the digest of the file they came from, and
    the notes on a 1.x file (`legacy_settings`)."""
    if file.state == "missing":
        return source._get_default_config(), None, ()
    problem = None
    try:
        content = source_file.read_operator_file(file.path)
        parsed = document.parse_interchange(content)
        refuse_redacted(parsed)
        document.refuse_references(parsed.config)
        parsed = legacy_settings.carry_over(parsed, source)
        validate_file_settings(source, parsed.config, legacy=parsed.legacy)
    except document.DocumentError as error:
        problem = error.reason
    except document.ConfigInvalid as error:
        problem = str(error)
    except OSError as error:
        problem = source_file.os_problem(error)
    if problem is not None:
        raise document.OperatorRefusal(
            "CONFIG_INVALID",
            f"The configuration file {file.path} cannot be imported: {problem.rstrip('.')}.\n"
            "Nothing was imported and the file was not changed. Fix it, then restart.",
        )
    source._migrate_config(parsed.config)
    return parsed.config, source_file.digest(content), parsed.notes


@dataclass(frozen=True, eq=False)
class _Import:
    """The first configuration, ready to be stored."""

    stored: document.StoredDocument = field(repr=False)
    roles: int
    # The digest of the file, None for the defaults.
    sha256: str | None
    # The SSE-C connections, the roles that can't be used, and the settings whose 1.8 value differs
    # from the written one; logged once it is stored.
    notes: tuple[str, ...]


def _prepare_import(
    source: ConfigurationFile, key_source: protection.KeySource, file: source_file.SourceFile, origin: str
) -> _Import:
    """Everything of an import that can be refused, and the key it needs. Writes nothing else."""
    config, sha256, carried = _read_import(source, file)
    try:
        first, notes = _first_document(
            source, config, key_source, keep_private_endpoints=origin != control_record.FRESH
        )
        document.dump_stored(first)  # refuses what could not be stored
    except protection.KeySourceError as error:
        raise document.OperatorRefusal("CONFIG_KEY_UNAVAILABLE", f"{error}. Nothing was imported.") from None
    except document.OperatorRefusal:
        raise
    except document.DocumentError as error:
        raise _not_stored(error) from None
    return _Import(first, len(config["roles"]), sha256, (*carried, *notes))


def _not_stored(error: document.DocumentError) -> document.OperatorRefusal:
    return document.OperatorRefusal(
        error.code, f"The configuration could not be stored: {error.reason.rstrip('.')}. Nothing was imported."
    )


def _import(
    source: ConfigurationFile,
    stored: DatabaseConfiguration,
    key_source: protection.KeySource,
    file: source_file.SourceFile,
    origin: str,
    *,
    package: bool,
) -> None:
    if file.state != "missing":
        logger.info("Importing the configuration from %s.", file.path)
    prepared = _prepare_import(source, key_source, file, origin)
    imported = None
    if prepared.sha256 is not None:
        imported = {
            "kind": control_record.PACKAGE_FILE if package else control_record.CONFIGURED_FILE,
            "sha256": prepared.sha256,
            # A read-only source is the operator's: it is never touched, also when it becomes writable.
            "retirement": "pending" if file.state == "writable" else "kept",
        }
    try:
        if not stored.initialize(prepared.stored, imported):
            return
    except document.DocumentError as error:
        raise _not_stored(error) from None
    for note in prepared.notes:
        logger.warning("%s", note)
    if imported is not None:
        logger.info("Configuration imported from %s roles=%d", file.path, prepared.roles)
        if imported["retirement"] == "kept":
            logger.warning(
                "The imported configuration file %s is read-only, so it stays where it is. It is no longer the "
                "configuration authority.",
                file.path,
            )
    elif origin != control_record.FRESH:
        logger.warning(
            "This installation already has accounts, but there is no configuration file at %s. ASM starts with the "
            "default settings; accounts and role grants were kept. Add the missing roles again, or restore the file "
            "and run asm config apply.",
            file.path,
        )


def _first_document(
    source: ConfigurationFile, config: dict, key_source: protection.KeySource, *, keep_private_endpoints: bool
) -> tuple[document.StoredDocument, tuple[str, ...]]:
    """The document to store: secrets encrypted, and what 1.x already did with this file still allowed.

    The only place besides `asm config approve-sse` that approves an SSE-C role: 1.x sent its key to
    this endpoint as soon as the variable was set. The second value says so, per role, and names the
    incomplete roles: 1.x started with them too.
    """
    empty = document.StoredDocument({"roles": []})
    sse_roles = [role for role in config["roles"] if role.get("sse_type") == "SSE-C"]
    working = [role for role in sse_roles if source.customer_key_problem(role) is None]
    ring = _read_key_ring(key_source)
    if ring is None and (keep_private_endpoints or working or protection.needs_key(config, empty)):
        ring = protection.create_default_key(key_source)
    result = protection.protect_update(config, empty, ring)
    notes = []
    for role in sse_roles:
        name, endpoint = str(role.get("name")), document.shown_endpoint(role)
        problem = "its customer key is not installed"
        if role in working:
            try:
                result = protection.approve_sse_role(result, name, ring, endpoint=document.role_endpoint(role))
            except document.DocumentError as error:
                problem = error.reason
            else:
                notes.append(f"role '{name}': its SSE-C connection to {endpoint} was approved by the import")
                continue
        notes.append(
            f"role '{name}': its SSE-C connection to {endpoint} is not approved ({problem}). Run asm config "
            "approve-sse to use the role"
        )
    if keep_private_endpoints:
        result = protection.grant_endpoint_exception(result, ring)
    notes += [
        f"role '{role.name}' is imported, but it can't be used: {role.reason}. Complete or remove it on the Roles page"
        for role in protection.open_document(result, ring).roles
        if role.unavailable == "ROLE_CONFIGURATION_INVALID"
    ]
    return result, tuple(notes)


def retire_source(source: ConfigurationFile, stored: DatabaseConfiguration) -> Path:
    """Rename the imported file, or say that it stays. Called when every account is adopted too.

    Returns where that file was, so that the caller can look for plaintext that stays there.
    """
    control = stored.read_state().control
    path, imported = imported_file(source, control), control.source
    if imported is None or imported["retirement"] in ("retired", "kept"):
        return path
    retirement = source_file.retire(path, imported["sha256"])
    if retirement == "retained":
        logger.warning(
            "Configuration was imported, but the original plaintext file could not be retired. It is no longer the "
            "configuration authority."
        )
    stored.record_source(imported, {**imported, "retirement": retirement})
    # Not repeated after a rename. While the rename keeps failing, every start warns: the file is still there.
    if leftovers := source_file.plaintext_leftovers(path):
        logger.warning("%s File: %s", source_file.PLAINTEXT_LEFT, ", ".join(str(left.absolute()) for left in leftovers))
    return path
