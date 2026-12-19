"""Startup: which configuration is the authority, the one-time import of a 1.x file, its retirement.

The control row remembers the decision, so it is made once. Everything here may run again after an
interruption at any point: an initialized configuration is never imported over, and the imported
file is renamed only after its content is committed.

A refusal is an `OperatorRefusal` whose reason is the whole message; the caller exits.
"""

import logging
from collections.abc import Mapping

from another_s3_manager import control_record
from another_s3_manager.configuration import document, protection, source_file
from another_s3_manager.configuration.service import (
    MANAGED_SOURCE_REQUIRED,
    ConfigurationFile,
    DatabaseConfiguration,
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
    "ignore it, or stop ASM and switch to managed mode."
)
_MODE_MISMATCH = "The requested mode differs from the recorded mode. Stop ASM and run asm config switch-mode."


def requested_mode(environ: Mapping[str, str]) -> str:
    mode = environ.get(MODE_VARIABLE) or "auto"
    if mode not in _MODES:
        raise document.OperatorRefusal(
            "CONFIG_INVALID", f"{MODE_VARIABLE} must be {', '.join(_MODES[:-1])} or managed."
        )
    return mode


def choose_mode(requested: str, recorded: str, file: source_file.SourceFile, *, fallback: bool) -> str:
    """The mode to run in. `fallback`: the file is only the one inside the package, which nobody selected."""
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
        raise document.OperatorRefusal("CONFIG_INVALID", f"{_MODE_MISMATCH}\nRecorded mode: {recorded}")
    if recorded == "database" and requested == "auto" and file.state == "read-only" and not fallback:
        raise document.OperatorRefusal("CONFIG_INVALID", _MODE_AMBIGUOUS)
    return recorded


def check(source: ConfigurationFile, requested: str, recorded: str, *, fallback: bool) -> None:
    """Refuse what `activate` would refuse, before the schema is migrated and while 1.8 can still start."""
    file = source_file.inspect(source.CONFIG_FILE)
    if choose_mode(requested, recorded, file, fallback=fallback) == "database" and recorded == "uninitialized":
        _read_import(source, file)


def activate(
    source: ConfigurationFile,
    stored: DatabaseConfiguration,
    key_source: protection.KeySource,
    requested: str,
    *,
    fallback: bool,
) -> control_record.ControlRecord:
    """The recorded authority, after recording one if this database has none yet."""
    for _ in range(_ATTEMPTS):
        control = stored.read_state().control
        file = source_file.inspect(source.CONFIG_FILE)
        mode = choose_mode(requested, control.mode, file, fallback=fallback)
        if control.mode == "database":
            _read_key_ring(key_source)
        if control.mode != "uninitialized":
            return control
        # Either call changes nothing when another process is faster; the next round follows that one.
        if mode == "managed":
            stored.initialize(None)
        else:
            _import(source, stored, key_source, file, control.origin)
    raise document.OperatorRefusal("CONFIG_UNAVAILABLE", "The configuration mode could not be recorded. Restart ASM.")


def _read_key_ring(key_source: protection.KeySource) -> protection.KeyRing | None:
    """A source that is selected but broken stops the start; a missing default key does not."""
    try:
        return protection.read_key_ring(key_source)
    except protection.KeySourceError as error:
        raise document.OperatorRefusal(
            "CONFIG_KEY_UNAVAILABLE", f"The configuration key can't be used. {error}."
        ) from None


def _read_import(source: ConfigurationFile, file: source_file.SourceFile) -> tuple[dict, str | None]:
    """The complete settings of the first configuration, and the digest of the file they came from."""
    if file.state == "missing":
        return source._get_default_config(), None
    problem = None
    try:
        content = source_file.read_operator_file(file.path)
        parsed = document.parse_interchange(content)
        refuse_redacted(parsed)
        document.refuse_references(parsed.config)
        validate_file_settings(source, parsed.config)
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
    return parsed.config, source_file.digest(content)


def _import(
    source: ConfigurationFile,
    stored: DatabaseConfiguration,
    key_source: protection.KeySource,
    file: source_file.SourceFile,
    origin: str,
) -> None:
    config, sha256 = _read_import(source, file)
    upgraded = origin != control_record.FRESH
    try:
        first = _first_document(source, config, key_source, keep_private_endpoints=upgraded)
        imported = None
        if sha256 is not None:
            # A read-only source is the operator's: it is never renamed.
            retirement = "pending" if file.state == "writable" else "retained"
            imported = {"kind": "legacy-file", "sha256": sha256, "retirement": retirement}
        created = stored.initialize(first, imported)
    except protection.KeySourceError as error:
        raise document.OperatorRefusal("CONFIG_KEY_UNAVAILABLE", f"{error}. Nothing was imported.") from None
    except document.DocumentError as error:
        raise document.OperatorRefusal(
            error.code, f"The configuration could not be stored: {error.reason.rstrip('.')}. Nothing was imported."
        ) from None
    if not created:
        return
    if sha256 is not None:
        logger.info("Configuration imported from %s roles=%d", file.path, len(config["roles"]))
    elif upgraded:
        logger.warning(
            "This installation already has accounts, but there is no configuration file at %s. ASM starts with the "
            "default settings; accounts and role grants were kept. Add the missing roles again, or restore the file "
            "and run asm config apply.",
            file.path,
        )


def _first_document(
    source: ConfigurationFile, config: dict, key_source: protection.KeySource, *, keep_private_endpoints: bool
) -> document.StoredDocument:
    """The document to store: secrets encrypted, and what 1.x already did with this file still allowed.

    The only place besides `asm config approve-sse` that approves an SSE-C role: 1.x sent its key to
    this endpoint as soon as the variable was set.
    """
    empty = document.StoredDocument({"roles": []})
    sse_roles = [role for role in config["roles"] if role.get("sse_type") == "SSE-C"]
    working = [role for role in sse_roles if source.customer_key_problem(role) is None]
    ring = _read_key_ring(key_source)
    if ring is None and (keep_private_endpoints or working or protection.needs_key(config, empty)):
        ring = protection.create_default_key(key_source)
    result = protection.protect_update(config, empty, ring)
    for role in sse_roles:
        name, endpoint = str(role.get("name")), document.shown_endpoint(role)
        problem = "its customer key is not installed"
        if role in working:
            try:
                result = protection.approve_sse_role(result, name, ring, endpoint=document.role_endpoint(role))
            except document.DocumentError as error:
                problem = error.reason
            else:
                logger.warning("role '%s': its SSE-C connection to %s was approved by the import", name, endpoint)
                continue
        logger.warning(
            "role '%s': its SSE-C connection to %s is not approved (%s). Run asm config approve-sse to use the role",
            name,
            endpoint,
            problem,
        )
    return protection.grant_endpoint_exception(result, ring) if keep_private_endpoints else result


def retire_source(source: ConfigurationFile, stored: DatabaseConfiguration) -> None:
    """Rename the imported file, or say that it stays. Called when every account is adopted too."""
    imported = stored.read_state().control.source
    if imported is None or imported["retirement"] == "retired":
        return
    retirement = source_file.retire(source.CONFIG_FILE, imported["sha256"])
    if retirement == "retained":
        logger.warning(
            "Configuration was imported, but the original plaintext file could not be retired. It is no longer the "
            "configuration authority."
        )
    stored.record_retirement(imported, retirement)
