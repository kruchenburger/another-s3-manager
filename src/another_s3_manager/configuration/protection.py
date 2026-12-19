"""Protection of a stored configuration: its key, encrypted secrets, approvals and key maintenance.

Only constructions of the `cryptography` library and HMAC-SHA256 are used:

- a role secret is a Fernet token over `{"v": 1, "role", "field", "value"}`, so it opens only for
  the role and field it was stored for;
- the key check is a Fernet token over a fixed text and tells a wrong key from a damaged value;
- an approval tag is an HMAC under a key derived with HKDF from each configuration key, over
  canonical JSON whose `purpose` separates SSE-C approvals from the private-endpoint exception.

Every function takes a document and a key ring and returns a new document; only the key source
functions read the environment mapping, or touch a file. A key, a secret or a decrypted value
never reaches a repr, a log or an error.
"""

import base64
import hmac
import json
import logging
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from another_s3_manager.configuration import document as documents
from another_s3_manager.configuration.document import DocumentError, Protection, StoredDocument
from another_s3_manager.secret_files import create_secret_file

logger = logging.getLogger("another_s3_manager.config")

KEY_FILE_VARIABLE = "ASM_CONFIG_KEY_FILE"
KEY_VARIABLE = "ASM_CONFIG_KEY"
DEFAULT_KEY_FILE_NAME = "config.key"

_ENVELOPE_FORMAT = 1
_KEY_CHECK = b"asm-config-key-check-v1"
_MAC_INFO = b"asm-config-mac-v1"
_FERNET_KEY = re.compile(r"[A-Za-z0-9_-]{43}=")

KeyState = Literal["not-needed", "available", "missing", "mismatch"]


# --- Key source ------------------------------------------------------------------------------


class KeySourceError(Exception):
    """The selected key source can't be used. Names the source, never its content."""


@dataclass(frozen=True, eq=False)
class KeySource:
    """Where the configuration key comes from: the variable (or default file) that won."""

    name: str
    default_path: Path
    path: Path | None = None
    value: str | None = field(default=None, repr=False)

    @property
    def is_default(self) -> bool:
        return self.name == DEFAULT_KEY_FILE_NAME


@dataclass(frozen=True, eq=False)
class KeyRing:
    """The configuration keys, newest first: the first one encrypts and signs, all of them verify."""

    _fernet: MultiFernet = field(repr=False)
    _mac_keys: tuple[bytes, ...] = field(repr=False)


def select_key_source(environ: Mapping[str, str], data_dir: Path) -> KeySource:
    """`ASM_CONFIG_KEY_FILE`, else `ASM_CONFIG_KEY`, else `<data_dir>/config.key`.

    A variable that is present wins even when it is empty: `read_key_ring` then refuses it
    instead of falling through to another key.
    """
    default = data_dir / DEFAULT_KEY_FILE_NAME
    if KEY_FILE_VARIABLE in environ:
        path = environ[KEY_FILE_VARIABLE]
        return KeySource(KEY_FILE_VARIABLE, default, path=Path(path) if path.strip() else None)
    if KEY_VARIABLE in environ:
        return KeySource(KEY_VARIABLE, default, value=environ[KEY_VARIABLE])
    return KeySource(DEFAULT_KEY_FILE_NAME, default, path=default)


def read_key_ring(source: KeySource) -> KeyRing | None:
    """The keys of the selected source; None only when the default file doesn't exist.

    Raises KeySourceError for a source that is empty, unreadable or malformed.
    """
    text = source.value
    if text is None and source.path is not None:
        problem = None
        try:
            # One byte per character: a non-ASCII file is refused below, without a decoder error.
            text = source.path.read_text(encoding="latin-1")
        except FileNotFoundError:
            if source.is_default and not source.path.is_symlink():
                return None
            problem = "the file does not exist"
        except OSError as error:
            problem = f"the file cannot be read ({error.strerror or error.__class__.__name__})"
        if problem:
            raise KeySourceError(f"{source.name}: {problem}")
    keys = (text or "").split()
    if not keys:
        raise KeySourceError(f"{source.name}: no key found; expected one or more Fernet keys, newest first")
    for position, key in enumerate(keys, start=1):
        if not _FERNET_KEY.fullmatch(key):
            raise KeySourceError(f"{source.name}: key {position} is not a valid Fernet key")
    return KeyRing(
        MultiFernet([Fernet(key) for key in keys]),
        tuple(_mac_key(base64.urlsafe_b64decode(key)) for key in keys),
    )


def create_default_key(source: KeySource) -> KeyRing:
    """Generate `<data_dir>/config.key` durably; an already existing file is used as it is."""
    if not source.is_default:
        raise KeySourceError(f"{source.name}: a key is generated only for the default source")
    problem = None
    created = False
    try:
        created = create_secret_file(source.default_path, Fernet.generate_key().decode("ascii") + "\n")
    except OSError as error:
        problem = error.strerror or error.__class__.__name__
    if problem:
        raise KeySourceError(
            f"The configuration key could not be created in the data directory ({problem}); "
            f"make it writable or set {KEY_FILE_VARIABLE}"
        )
    ring = read_key_ring(source)
    if ring is None:
        raise KeySourceError(f"{source.name}: the file disappeared while it was being created")
    if created:
        logger.warning(
            "Generated the configuration key %s. Back it up together with the database: "
            "stored credentials can't be read without it.",
            source.default_path,
        )
    return ring


def ring_for_new_values(document: StoredDocument, ring: KeyRing | None, source: KeySource) -> KeyRing:
    """The ring that may protect a new value; generates the default key only for a first one.

    A document that already has protected values never gets a new key: its own key must be
    restored, or recovered from, first.
    """
    if ring is None and key_state(document, None) == "not-needed":
        return create_default_key(source)
    return _require_ring(document, ring)


def trial_ring() -> KeyRing:
    """A key nobody keeps: it shows what a change would store while nothing may be written yet."""
    key = Fernet.generate_key()
    return KeyRing(MultiFernet([Fernet(key)]), (_mac_key(base64.urlsafe_b64decode(key)),))


def default_key_matches(document: StoredDocument, source: KeySource) -> bool:
    """Whether a configured key hides the default file that actually fits (a precedence mistake)."""
    if source.is_default:
        return False
    try:
        ring = read_key_ring(KeySource(DEFAULT_KEY_FILE_NAME, source.default_path, path=source.default_path))
    except KeySourceError:
        return False
    return ring is not None and key_state(document, ring) == "available"


# --- Primitives ------------------------------------------------------------------------------


def _mac_key(key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_MAC_INFO).derive(key)


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _tag(mac_key: bytes, payload: dict) -> str:
    digest = hmac.digest(mac_key, _canonical_json(payload), "sha256")
    return "v1." + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _sign(ring: KeyRing, payload: dict) -> str:
    return _tag(ring._mac_keys[0], payload)


def _verify(ring: KeyRing, payload: dict, tag: Any) -> bool:
    if not isinstance(tag, str):
        return False
    sent = tag.encode("utf-8", "surrogatepass")
    matches = [hmac.compare_digest(_tag(key, payload).encode("ascii"), sent) for key in ring._mac_keys]
    return any(matches)


def _decrypt(ring: KeyRing, token: Any) -> bytes | None:
    if not isinstance(token, str):
        return None
    try:
        return ring._fernet.decrypt(token)
    except (InvalidToken, ValueError):  # ValueError: a token that isn't ASCII
        return None


def _seal(ring: KeyRing, role: str, field_name: str, value: str) -> dict:
    """The stored envelope of a role secret, under the first key."""
    plaintext = json.dumps(
        {"v": _ENVELOPE_FORMAT, "role": role, "field": field_name, "value": value}, separators=(",", ":")
    )
    token = ring._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
    return {"encrypted": {"format": _ENVELOPE_FORMAT, "token": token}}


def _open(ring: KeyRing, role: Any, field_name: str, envelope: Any) -> str | None:
    """The secret of an envelope stored for exactly this role and field, else None."""
    if not isinstance(envelope, dict) or envelope.keys() != {"encrypted"}:
        return None
    inner = envelope["encrypted"]
    if not isinstance(inner, dict) or inner.keys() != {"format", "token"}:
        return None
    if type(inner["format"]) is not int or inner["format"] != _ENVELOPE_FORMAT:
        return None
    plaintext = _decrypt(ring, inner["token"])
    if plaintext is None:
        return None
    try:
        content = documents.parse_json(plaintext, max_bytes=documents.MAX_STORED_BYTES)
    except DocumentError:
        return None
    value = content.pop("value", None)
    if not isinstance(value, str) or not documents.same_json(
        content, {"v": _ENVELOPE_FORMAT, "role": role, "field": field_name}
    ):
        return None
    return value


def _approval(role: dict) -> dict:
    """What an approval signs: the opened stored role without its editable fields, not normalized."""
    return {"purpose": "sse-role", "format": 1, "role": documents.connection_fields(role)}


_ENDPOINT_EXCEPTION = {"purpose": "endpoint-exception", "value": "legacy-compatible"}


# --- Reading ---------------------------------------------------------------------------------


@dataclass(frozen=True, eq=False)
class OpenedRole:
    """One stored role, checked. `role` has its secrets opened and is set only when it is usable."""

    name: str | None
    role: dict | None = field(repr=False)
    # None when usable, else the stable code; `reason` is safe operator text.
    unavailable: str | None = None
    reason: str | None = None
    unreadable_fields: tuple[str, ...] = ()
    # The stored SSE-C approval is valid (also when the role's settings make it unavailable).
    approved: bool = False


@dataclass(frozen=True, eq=False)
class OpenedDocument:
    """The verification result that lives beside a document, never inside its roles."""

    key_state: KeyState
    roles: tuple[OpenedRole, ...]
    endpoint_exception: Literal["none", "valid", "invalid"]


def _secret_fields(role: Any) -> list[str]:
    """The secret fields of a stored role that hold something (a blank value is no secret)."""
    if not isinstance(role, dict):
        return []
    return [name for name in documents.ROLE_SECRET_FIELDS if role.get(name) not in (None, "")]


def _has_protected_values(config: dict, protection: Protection) -> bool:
    return (
        protection.endpoint_exception_tag is not None
        or bool(protection.sse_roles)
        or any(_secret_fields(role) for role in config["roles"])
    )


def _settled(config: dict, protection: Protection) -> StoredDocument:
    """The changed document. Its key check goes with the last value it guarded.

    Otherwise a document with nothing left to protect would still demand its old key.
    """
    if not _has_protected_values(config, protection):
        protection = replace(protection, key_check=None)
    return StoredDocument(config, protection)


def key_state(document: StoredDocument, ring: KeyRing | None) -> KeyState:
    """Whether the document needs the key, and whether `ring` is the right one."""
    protection = document.protection
    if protection.key_check is None and not _has_protected_values(document.config, protection):
        return "not-needed"
    if ring is None:
        return "missing"
    return "available" if _decrypt(ring, protection.key_check) == _KEY_CHECK else "mismatch"


def _open_role(role: dict, ring: KeyRing | None) -> tuple[dict, tuple[str, ...]]:
    """A private copy with its secrets opened, and the fields that stayed closed."""
    result = deepcopy(role)
    unreadable = []
    for name in _secret_fields(role):
        value = _open(ring, role.get("name"), name, role[name]) if ring is not None else None
        if value is None:
            unreadable.append(name)
        else:
            result[name] = value
    return result, tuple(unreadable)


def _is_approved(opened: dict, ring: KeyRing, document: StoredDocument) -> bool:
    """Whether the stored tag approves this SSE-C role, given with every secret opened."""
    name = opened.get("name")
    if opened.get("sse_type") != "SSE-C" or not isinstance(name, str):
        return False
    return _verify(ring, _approval(opened), document.protection.sse_roles.get(name))


def open_document(document: StoredDocument, ring: KeyRing | None) -> OpenedDocument:
    """Open every secret and verify every tag. One bad role never affects another one.

    A key that doesn't open the key check opens nothing: the affected roles are unavailable and
    the private-endpoint exception isn't valid, which means the strict endpoint policy.
    """
    state = key_state(document, ring)
    usable = ring if state == "available" else None

    def check(role: Any, problem: str | None) -> OpenedRole:
        if not isinstance(role, dict) or not isinstance(role.get("name"), str):
            return OpenedRole(None, None, "ROLE_CONFIGURATION_INVALID", problem)
        name = role["name"]
        if problem is not None:
            return OpenedRole(name, None, "ROLE_CONFIGURATION_INVALID", problem)
        opened, unreadable = _open_role(role, usable)
        if unreadable:
            reason = f"{', '.join(unreadable)} could not be read"
            return OpenedRole(name, None, "ROLE_CREDENTIAL_UNAVAILABLE", reason, unreadable)
        approved = usable is not None and _is_approved(opened, usable, document)
        problem = documents.role_settings_problem(opened)
        if problem is not None:
            return OpenedRole(name, None, "ROLE_CONFIGURATION_INVALID", problem, approved=approved)
        if role.get("sse_type") == "SSE-C" and not approved:
            return OpenedRole(name, None, "ROLE_OPERATOR_APPROVAL_REQUIRED", "the SSE-C connection is not approved")
        return OpenedRole(name, opened, approved=approved)

    roles = document.config["roles"]
    tag = document.protection.endpoint_exception_tag
    valid = tag is not None and usable is not None and _verify(usable, _ENDPOINT_EXCEPTION, tag)
    return OpenedDocument(
        state,
        tuple(check(role, problem) for role, problem in zip(roles, documents.stored_role_problems(roles))),
        "none" if tag is None else "valid" if valid else "invalid",
    )


def web_locked_roles(document: StoredDocument, opened: OpenedDocument) -> frozenset[str]:
    """The roles whose connection a web save can't change (`document.enforce_web_authority`).

    The approved ones. While the key is missing or wrong no approval can be verified, so every
    role with a stored tag counts: a save during the outage must not cost a valid approval. This
    grants nothing, the tag is still verified before the role is used.
    """
    if opened.key_state not in ("missing", "mismatch"):
        return frozenset(role.name for role in opened.roles if role.approved and role.name is not None)
    roles = document.config["roles"]
    return frozenset(
        name
        for name in document.protection.sse_roles
        if [role.get("sse_type") for role in _roles_named(roles, name)] == ["SSE-C"]
    )


# --- Writing ---------------------------------------------------------------------------------


def _require_ring(document: StoredDocument, ring: KeyRing | None) -> KeyRing:
    if ring is None or key_state(document, ring) not in ("available", "not-needed"):
        raise DocumentError("CONFIG_KEY_UNAVAILABLE", "the configuration key is missing or does not match")
    return ring


def _with_key_check(protection: Protection, ring: KeyRing) -> Protection:
    """The first protected value brings the key check along."""
    if protection.key_check is not None:
        return protection
    return replace(protection, key_check=_new_key_check(ring))


def _new_key_check(ring: KeyRing) -> str:
    return ring._fernet.encrypt(_KEY_CHECK).decode("ascii")


def _roles_named(roles: list, name: Any) -> list[dict]:
    return [role for role in roles if isinstance(role, dict) and role.get("name") == name]


def _stored_secrets(stored: StoredDocument, role: dict, name: str) -> list:
    """What the stored role of the same name holds in this field: an envelope, or a damaged value."""
    same = _roles_named(stored.config["roles"], role.get("name"))
    return [old[name] for old in same if name in _secret_fields(old)]


def _is_carried_over(role: dict, name: str, stored: StoredDocument) -> bool:
    return any(documents.same_json(role[name], old) for old in _stored_secrets(stored, role, name))


def needs_key(config: dict, stored: StoredDocument) -> bool:
    """Whether storing these settings encrypts something: a secret sent as text."""
    return any(
        isinstance(role[name], str) and not _is_carried_over(role, name, stored)
        for role in config["roles"]
        for name in _secret_fields(role)
    )


def protect_update(config: dict, stored: StoredDocument, ring: KeyRing | None) -> StoredDocument:
    """The document to store for validated settings that replace `stored`.

    A secret that `document.preserve_role_secrets` carried over keeps its stored value byte for
    byte and needs no key, readable or not: a damaged value (or text that was never encrypted)
    keeps its role unavailable until it is replaced or cleared. A secret sent again with the value
    its envelope holds keeps that envelope. Any other text is encrypted under the first key. An
    SSE-C approval is carried, unchecked, only while its role's connection is the stored one;
    nothing here approves or repairs anything.
    """
    protection = stored.protection
    if needs_key(config, stored):
        ring = _require_ring(stored, ring)
        protection = _with_key_check(protection, ring)
    roles = []
    for index, role in enumerate(config["roles"]):
        role = deepcopy(role)
        for name in _secret_fields(role):
            role[name] = _protected_secret(role, name, stored, ring, where=f"roles[{index}].{name}")
        roles.append(role)
    approvals = {
        name: tag
        for name, tag in protection.sse_roles.items()
        if _same_connection(_roles_named(roles, name), _roles_named(stored.config["roles"], name))
    }
    return _settled({**deepcopy(config), "roles": roles}, replace(protection, sse_roles=approvals))


def _protected_secret(role: dict, name: str, stored: StoredDocument, ring: KeyRing | None, *, where: str) -> Any:
    value = role[name]
    if _is_carried_over(role, name, stored):
        return value
    if isinstance(value, dict):
        raise DocumentError("CONFIG_RUNTIME_FIELD", f"{where} holds an encrypted value")
    if not isinstance(value, str) or not isinstance(role.get("name"), str) or ring is None:
        raise DocumentError("CONFIG_INVALID", f"{where} must be a string")
    for old in _stored_secrets(stored, role, name):
        if _open(ring, role["name"], name, old) == value:
            return deepcopy(old)
    return _seal(ring, role["name"], name, value)


def _same_connection(new: list[dict], old: list[dict]) -> bool:
    return (
        len(new) == len(old) == 1
        and new[0].get("sse_type") == "SSE-C"
        and documents.same_json(documents.connection_fields(new[0]), documents.connection_fields(old[0]))
    )


# --- Operator approval -----------------------------------------------------------------------


def approval_endpoint(role: dict) -> str:
    """How the operator names where a role's customer key goes: its exact endpoint URL, or `aws`."""
    return role.get("endpoint_url") or "aws"


def approve_sse_role(document: StoredDocument, name: str, ring: KeyRing | None, *, endpoint: str) -> StoredDocument:
    """Approve the stored connection of one SSE-C role; `endpoint` must name where its key goes.

    The only place that turns an unapproved role into an approved one. Callers: the console
    command, and the 1.x import for roles whose customer key was already set.
    """
    ring = _require_ring(document, ring)
    roles = document.config["roles"]
    found = [
        (role, problem)
        for role, problem in zip(roles, documents.stored_role_problems(roles))
        if isinstance(role, dict) and role.get("name") == name
    ]
    if not found:
        raise DocumentError("CONFIG_INVALID", "there is no such role")
    role, problem = found[0]
    if problem is None:
        role, unreadable = _open_role(role, ring)
        if unreadable:
            raise DocumentError("ROLE_CREDENTIAL_UNAVAILABLE", f"{', '.join(unreadable)} could not be read")
        problem = documents.role_settings_problem(role)
    if problem is None and role.get("sse_type") != "SSE-C":
        problem = "the role does not use SSE-C"
    if problem is None and endpoint != approval_endpoint(role):
        problem = "the endpoint differs from the stored one"
    if problem is not None:
        raise DocumentError("ROLE_CONFIGURATION_INVALID", problem)
    protection = _with_key_check(document.protection, ring)
    tags = {**protection.sse_roles, name: _sign(ring, _approval(role))}
    return replace(document, protection=replace(protection, sse_roles=tags))


def grant_endpoint_exception(document: StoredDocument, ring: KeyRing | None) -> StoredDocument:
    """Keep private storage endpoints reachable for an upgraded installation (the 1.x import only)."""
    ring = _require_ring(document, ring)
    protection = _with_key_check(document.protection, ring)
    return replace(document, protection=replace(protection, endpoint_exception_tag=_sign(ring, _ENDPOINT_EXCEPTION)))


def remove_endpoint_exception(document: StoredDocument) -> StoredDocument:
    return _settled(document.config, replace(document.protection, endpoint_exception_tag=None))


# --- Key maintenance -------------------------------------------------------------------------


@dataclass(frozen=True, eq=False)
class KeyMaintenance:
    """A rekeyed or recovered document and what the operator must be told, by name only."""

    document: StoredDocument
    # (role, field) of every secret that stays unreadable; its envelope is kept.
    unreadable: tuple[tuple[str, str], ...]
    # Rekey: approvals that were invalid and stay so. Recover: approvals that were removed.
    approvals: tuple[str, ...]
    # Rekey: the endpoint exception was invalid and stays so. Recover: it was removed.
    endpoint_exception: bool


def _open_for_maintenance(document: StoredDocument, ring: KeyRing | None) -> list[tuple[str, dict, tuple[str, ...]]]:
    """(label, role opened as far as it goes, fields that stayed closed) per stored role."""
    opened = []
    for index, role in enumerate(document.config["roles"]):
        if not isinstance(role, dict):
            opened.append((f"roles[{index}]", {}, ()))
            continue
        label = role["name"] if isinstance(role.get("name"), str) else f"roles[{index}]"
        opened.append((label, *_open_role(role, ring)))
    return opened


def _unreadable(opened: list[tuple[str, dict, tuple[str, ...]]]) -> tuple[tuple[str, str], ...]:
    return tuple((label, name) for label, _, closed in opened for name in closed)


def open_settings(document: StoredDocument, ring: KeyRing | None) -> tuple[dict, tuple[tuple[str, str], ...]]:
    """The settings with every readable secret opened, and the (role, field) of the others."""
    opened = _open_for_maintenance(document, ring if key_state(document, ring) == "available" else None)
    roles = [role for stored, (_, role, _) in zip(document.config["roles"], opened) if isinstance(stored, dict)]
    return {**deepcopy(document.config), "roles": roles}, _unreadable(opened)


def rekey(document: StoredDocument, ring: KeyRing | None) -> KeyMaintenance:
    """Re-encrypt everything readable, and re-sign every valid tag, under the first key.

    The ring still holds the old keys, so a document from before or after the change is readable.
    Envelopes and tags that don't verify now are kept as they are and reported.
    """
    ring = _require_ring(document, ring)
    if key_state(document, ring) == "not-needed":
        return KeyMaintenance(document, (), (), False)
    opened = _open_for_maintenance(document, ring)
    roles = []
    signed = {}
    for role, (label, plain, closed) in zip(document.config["roles"], opened):
        role = deepcopy(role)
        for name in _secret_fields(role):
            if name not in closed:
                role[name] = _seal(ring, label, name, plain[name])
        if not closed and _is_approved(plain, ring, document):
            signed[label] = _sign(ring, _approval(plain))
        roles.append(role)
    protection = replace(
        document.protection,
        key_check=_new_key_check(ring),
        sse_roles={**document.protection.sse_roles, **signed},
    )
    exception = document.protection.endpoint_exception_tag
    exception_valid = exception is not None and _verify(ring, _ENDPOINT_EXCEPTION, exception)
    if exception_valid:
        protection = replace(protection, endpoint_exception_tag=_sign(ring, _ENDPOINT_EXCEPTION))
    return KeyMaintenance(
        StoredDocument({**document.config, "roles": roles}, protection),
        _unreadable(opened),
        tuple(name for name in protection.sse_roles if name not in signed),
        exception is not None and not exception_valid,
    )


def recover(document: StoredDocument, ring: KeyRing | None) -> KeyMaintenance:
    """Start over with a new key after the old one was lost. Refused while the key still works.

    Settings, role names and readable secrets stay. An unreadable envelope stays too, byte for
    byte: it keeps its role unavailable, while a removed `sse_kms_key_id` would silently mean
    the bucket's default key. Every approval and the endpoint exception are removed.
    """
    state = key_state(document, ring)
    if state == "available":
        raise DocumentError("CONFIG_INVALID", "the configuration key opens this configuration; nothing to recover")
    if state == "not-needed":
        raise DocumentError("CONFIG_INVALID", "this configuration has no protected values; nothing to recover")
    if ring is None:
        raise DocumentError("CONFIG_KEY_UNAVAILABLE", "recovery needs a new configuration key")
    return KeyMaintenance(
        _settled(document.config, Protection(key_check=_new_key_check(ring))),
        _unreadable(_open_for_maintenance(document, ring)),
        tuple(document.protection.sse_roles),
        document.protection.endpoint_exception_tag is not None,
    )
