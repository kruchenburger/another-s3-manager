"""Pure rules over configuration documents: their formats, and what a save may omit, change and publish.

Schema 2 has two forms. The interchange form (export, apply, files) is one flat object; a
document without `schema_version` is its legacy 1.x version. The stored form keeps the same
settings under `config` beside `protection` (`configuration.protection` owns those values).

Nothing here reads a file, the database or the process environment. Access rules, setting
resolvers and environment-dependent checks arrive through `UpdateEnvironment`.
"""

import dataclasses
import json
import logging
import math
import re
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Mapping
from copy import deepcopy
from typing import Any, Dict, Optional, Protocol

from another_s3_manager import accounts, storage

# The name operators already see for configuration messages.
logger = logging.getLogger("another_s3_manager.config")


class AccessRules(Protocol):
    """The Access public API used here; injected because importing it would reach the database."""

    def oidc_settings(self, config: dict, /) -> object: ...
    def rule_has_effect(self, rule: dict, /) -> bool: ...
    def validate_policy_settings(self, candidate: dict, old: dict, /) -> None: ...
    def read_cap_in_range(self, value: Any, /) -> bool: ...


class UpdateEnvironment(Protocol):
    """What preparing an update needs from its owner (the `config` module), looked up at each use."""

    access: AccessRules
    PRESIGNED_URL_HARD_CEILING: int

    def env_bootstrap(self) -> accounts.EnvBootstrap: ...
    def env_role_names(self) -> frozenset[str]: ...
    def default_lazy_loading(self) -> bool: ...
    def resolve_max_file_size(self, config: dict, /) -> int: ...
    def resolve_max_client_load(self, config: dict, /, *, env_fallback: bool = True) -> int: ...
    def resolve_move_max_objects(self, config: dict, /) -> int: ...
    def check_roles_encryption(self, roles: list, /) -> None: ...
    def check_changed_endpoints(self, roles: list, old_roles: list, /, *, compatible: bool) -> None: ...


class ConfigInvalid(Exception):
    """The configuration was refused; it is never applied and every read raises until it is fixed.

    Deliberately NOT a ValueError: adapters translate ValueError into 400 / tool
    errors, and an invalid config must never be mistaken for a bad request. Web
    answers 503 and MCP tools `code`, both with `public_message()`.
    """

    code = "CONFIG_INVALID"
    # What the stopped request left in the storage: a sentence for the client, set by Storage.
    left_behind = ""

    def public_message(self) -> str:
        """The one operator-facing reason, shared by every adapter."""
        return f"{self._public_reason()} {self.left_behind}".rstrip()

    def _public_reason(self) -> str:
        return _invalid_message(str(self))

    def public_detail(self) -> dict[str, str]:
        """The `detail` of the web answer."""
        return {"code": self.code, "message": self.public_message()}


def _invalid_message(reason: str) -> str:
    return f"Configuration is invalid and was not applied: {reason.rstrip('.')}."


class ConfigUnavailable(ConfigInvalid):
    """The configuration can't be read; nothing falls back to defaults or an older copy.

    The exception text is the safe reason for the log. Clients get the fixed message only.
    """

    code = "CONFIG_UNAVAILABLE"

    def _public_reason(self) -> str:
        return "Configuration is temporarily unavailable. Try again after the operator restores it."


class StoredNameInvalid(ConfigInvalid):
    """The configured database cannot store a role name or issuer. Also fatal at startup."""


class ConfigUpdateError(Exception):
    """A rejected settings update with the original API status and public reason."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# What an API client reads for each code, whatever the reason in the log says.
_PUBLIC_MESSAGES = {
    "CONFIG_INVALID_JSON": "Configuration must be a valid JSON object.",
    "CONFIG_PRECONDITION_INVALID": "If-Match must contain one configuration ETag returned by this instance.",
    "CONFIG_MANAGED": "Configuration is managed by the operator's file. Change that file to update settings.",
    "CONFIG_CONFLICT": "Configuration changed since you opened this page. Reload it before saving.",
    "CONFIG_TOO_LARGE": "Configuration exceeds the supported size limit.",
    "CONFIG_VERSION_UNSUPPORTED": "This configuration version is not supported by this ASM release.",
    "CONFIG_VERSION_REQUIRED": (
        "This configuration contains No buckets access rules. Use a client that sends schema_version 2."
    ),
    "CONFIG_OPERATOR_ONLY": (
        "This setting is controlled by the operator. Change it with `asm config` or in the managed file."
    ),
    "CONFIG_RUNTIME_FIELD": "Runtime and protection metadata cannot be saved as configuration.",
    "CONFIG_INTERPOLATION_FORBIDDEN": (
        "Environment references are allowed only in credential fields of an operator-managed file."
    ),
    "CONFIG_KEY_UNAVAILABLE": (
        "The configuration key is missing or does not match. "
        "Ask the operator to restore or recover it before storing credentials."
    ),
    "CONFIG_SAVE_FAILED": "Failed to update configuration. See the server logs.",
}


class DocumentError(Exception):
    """A refused document or change: a stable `code` and a reason that names fields, never values.

    Not a ValueError, for the same reason as ConfigInvalid.
    """

    def public_message(self) -> str:
        return _PUBLIC_MESSAGES.get(self.code) or _invalid_message(self.reason)

    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


class ConfigConflict(DocumentError):
    """The stored configuration is not the one this change was prepared against."""

    def __init__(self, current_generation: int):
        super().__init__("CONFIG_CONFLICT", _PUBLIC_MESSAGES["CONFIG_CONFLICT"])
        self.current_generation = current_generation


class OperatorRefusal(DocumentError):
    """A console command that was refused. `reason` is the whole message, ready to print."""


SCHEMA_VERSION = 2
MAX_INTERCHANGE_BYTES = 1024 * 1024
MAX_STORED_BYTES = 4 * 1024 * 1024
MAX_NESTING = 32
# The stored form keeps the settings one level deeper, so a file may not use the last level.
_MAX_INTERCHANGE_NESTING = MAX_NESTING - 1


# Role fields whose values are secrets: hidden from GET /api/config (and logs), accepted
# back as missing, empty or redacted, and preserved on blank. The one list for all three.
ROLE_SECRET_FIELDS = ("secret_access_key", "sse_kms_key_id")


# The secret placeholder a client may send back for a secret it was never shown.
_REDACTED_SECRET = "***REDACTED***"


# Fields of an SSE-C role that don't decide where its key goes: a web admin may change them on
# an operator-managed role, and an approval doesn't cover them. Everything else is the
# connection (endpoint, TLS, identity, credentials, encryption).
SSE_ROLE_EDITABLE_FIELDS = frozenset({"description", "allowed_buckets", "allow_delete"})


# The untouched first-boot placeholder role: it yields to an environment role of the same name.
DEFAULT_ROLE_PLACEHOLDER = {"name": "Default", "type": "default", "description": "Use default AWS credentials"}


# Role fields of server-side encryption (ASM-85); `sse_kms_key_id_set` is response-only.
_ROLE_SSE_FIELDS = ("sse_type", "sse_kms_key_id", "sse_customer_key_env")


# Role types whose saves carry a secret access key.
_SECRET_KEY_ROLE_TYPES = ("credentials", "s3_compatible")


class ConfigUpdate(dict):
    """A prepared document plus what its publication must prune and report."""

    removed_mapping_rules = ()
    added_roles: set[str]
    removed_roles: set[str]


def normalize_allowed_buckets(roles: list) -> None:
    """Validate bucket lists on a private copy of roles before publication."""
    for role in roles:
        if not isinstance(role, dict) or "allowed_buckets" not in role:
            continue
        try:
            role["allowed_buckets"] = accounts.validate_allowed_buckets(role["allowed_buckets"])
        except ValueError as error:
            raise ValueError(f"role '{role.get('name')}': {error}") from None


def check_env_role_conflicts(config: Dict[str, Any], report: accounts.EnvBootstrap) -> None:
    """A configured role may not share a name with an environment role, except the untouched placeholder."""
    names = {role["name"] for role in report.roles}
    if not names:
        return
    for role in config.get("roles", []) or []:
        if isinstance(role, dict) and role.get("name") in names and role != DEFAULT_ROLE_PLACEHOLDER:
            raise ConfigInvalid(
                f"role '{role['name']}' is defined in the configuration and by environment variables "
                f"({report.source_of(role['name'])}); rename or remove one"
            )


def with_env_roles(config: Dict[str, Any], report: accounts.EnvBootstrap) -> Dict[str, Any]:
    """The configuration with environment roles first and a yielded placeholder removed. Shares what it can."""
    if not report.roles:
        return config
    check_env_role_conflicts(config, report)
    names = {role["name"] for role in report.roles}
    own_roles = [role for role in config.get("roles", []) or [] if role.get("name") not in names]
    return {**config, "roles": list(report.roles) + own_roles}


def without_env_roles(roles: list, env_names: frozenset[str], stored_roles: list) -> list:
    """Save-side strip of environment roles that keeps the untouched `Default` placeholder.

    The placeholder is only hidden while an environment role named `Default` is active
    (the conflict check allows it); keeping it stored means turning compatibility off
    later gives `Default`, and its users' grants, back. The SPA never sends it (it can't see
    it), so it is carried over as it stands.
    """
    dropped = sorted(r.get("name") for r in roles if r.get("name") in env_names and r != DEFAULT_ROLE_PLACEHOLDER)
    kept = [r for r in roles if r.get("name") not in env_names]
    if "Default" in env_names:
        position = next((i for i, r in enumerate(roles) if r == DEFAULT_ROLE_PLACEHOLDER), None)
        if position is None:
            position = next((i for i, r in enumerate(stored_roles) if r == DEFAULT_ROLE_PLACEHOLDER), None)
        if position is not None:
            kept.insert(min(position, len(kept)), dict(DEFAULT_ROLE_PLACEHOLDER))
    if dropped:
        logger.warning("dropped environment role(s) %s from a config save", ", ".join(dropped))
    return kept


def role_name_changes(payload_names, old_config: Dict[str, Any], env_names: frozenset[str]) -> tuple[set, set]:
    """(added, removed) role names of a save; environment roles are never added or removed.

    Grants are pruned for these names, so an env role left out of (or repeated in) a save
    payload must not count, or every user's grant to it would be deleted.
    """
    old = {role["name"] for role in old_config.get("roles", []) if role.get("name")}
    payload = set(payload_names)
    return payload - old - env_names, old - payload - env_names


def env_role_unchanged(sent: Dict[str, Any], synthesized: Dict[str, Any]) -> bool:
    """A repeated environment role must be exactly what GET /api/config showed.

    GET hides every ROLE_SECRET_FIELDS value and adds managed_by_env: True (and
    sse_kms_key_id_set when a key ID exists, and available: True), so a
    missing, empty or redacted secret and those markers are accepted; every other field (description included) must match. Any other
    secret is refused, even the real one: accepting it would confirm a guess.
    """
    sent = dict(sent)
    for marker in ("managed_by_env", "available"):
        if sent.get(marker) is True:
            del sent[marker]
    if "sse_kms_key_id_set" in sent and sent["sse_kms_key_id_set"] is bool(synthesized.get("sse_kms_key_id")):
        del sent["sse_kms_key_id_set"]
    expected = {key: value for key, value in synthesized.items() if key not in ROLE_SECRET_FIELDS}
    for key in ROLE_SECRET_FIELDS:
        if sent.pop(key, None) not in (None, "", _REDACTED_SECRET):
            return False
    return sent == expected


def _drop_env_roles_from_update(roles: list, report: accounts.EnvBootstrap) -> list:
    """Refuse an edited environment role, silently drop an unchanged one."""
    synthesized = {role["name"]: role for role in report.roles}
    kept = []
    for role in roles:
        name = role.get("name") if isinstance(role, dict) else None
        if name not in synthesized:
            kept.append(role)
        elif not env_role_unchanged(role, synthesized[name]):
            raise ValueError(
                f"Role '{name}' is set by environment variables and can't be changed here. "
                f"Change {report.source_of(name)} and restart."
            )
    return kept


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
            role.pop("sse_kms_key_id", None)  # already gone when the clear above dropped it
        if "sse_customer_key_env" in kept and role.get("sse_type") != "SSE-C":
            del role["sse_customer_key_env"]


def preserve_role_secrets(new_roles: list[dict], old_roles: list[dict]) -> None:
    """Keep a stored secret that a save sends blank or redacted; a new role must send one.

    The one home of the preserve-on-blank rule for ROLE_SECRET_FIELDS (`POST /api/config`).
    A sent secret is trimmed. `secret_access_key` is required for credentials and
    s3_compatible roles; `sse_kms_key_id` is optional (blank on a new role, or without a
    stored one, means the bucket's default KMS key) and is kept only with SSE-KMS. A stored
    secret may be an encrypted envelope or a damaged value: it is carried over unopened. Raises ValueError with
    the operator-facing reason; the web route answers 400 with it.
    """
    existing = {role.get("name"): role for role in old_roles}
    for role in new_roles:
        clear_kms = role.pop("sse_kms_key_id_clear", False)
        _preserve_kms_key_id(role, existing.get(role.get("name")), clear=clear_kms)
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
        stored = existing[name].get("secret_access_key")
        if stored in (None, "", _REDACTED_SECRET):
            raise ValueError(f"secret_access_key is required for role '{name}'. Please provide it.")
        role["secret_access_key"] = deepcopy(stored)


def _preserve_kms_key_id(role: dict, old: Optional[dict], *, clear: bool) -> None:
    value = role.get("sse_kms_key_id")
    if isinstance(value, str) and value.strip() not in ("", _REDACTED_SECRET):
        role["sse_kms_key_id"] = value.strip()
        return
    if value is not None and not isinstance(value, str):
        return  # left as sent: the encryption rule refuses it with its reason
    stored = (old or {}).get("sse_kms_key_id")
    # Whatever is stored is kept, a damaged value of any type too: dropping it would silently mean
    # the bucket's default key.
    if role.get("sse_type") == "SSE-KMS" and stored not in (None, "", _REDACTED_SECRET) and not clear:
        role["sse_kms_key_id"] = deepcopy(stored)
    else:
        role.pop("sse_kms_key_id", None)


# The top-level settings that only the operator changes (`changed_operator_settings`).
OPERATOR_KEYS = ("auth", "mcp_oauth")


def preserve_auth_fields(new, old):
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
    result = ConfigUpdate(deepcopy(new))
    result.pop("auth_runtime", None)
    for key in OPERATOR_KEYS:
        if key not in result and key in old:
            result[key] = deepcopy(old[key])
    if "auth" in result:
        if type(result["auth"]) is not dict:
            raise ValueError("auth must be an object")
        result["auth"] = merge(result["auth"], old.get("auth", {}))
    return result


def merge_update(new: dict, old: dict, env: UpdateEnvironment) -> ConfigUpdate:
    """Validate updates and clean mappings without writing effective defaults."""
    result = preserve_auth_fields(new, old)
    if "mcp_oauth" not in old and result.get("mcp_oauth") == {}:
        del result["mcp_oauth"]  # what GET /api/config answers for an absent object: no change
    env_names = env.env_role_names()
    old_own_roles = [r for r in old.get("roles", []) if r.get("name") not in env_names]
    if "roles" not in result:
        result["roles"] = deepcopy(old_own_roles)
    result["roles"] = _drop_env_roles_from_update(result["roles"], env.env_bootstrap())
    normalize_allowed_buckets(result["roles"])
    merge_role_security_fields(result["roles"], old_own_roles)
    env.access.oidc_settings(result)
    removed = {r.get("name") for r in old_own_roles} - {r.get("name") for r in result["roles"]}
    diagnostics = drop_role_references(result, removed, env.access.rule_has_effect)
    env.access.oidc_settings(result)
    result.removed_mapping_rules = diagnostics
    return result


def drop_role_references(
    config: dict, removed: Collection[str], rule_has_effect: Callable[[dict], bool]
) -> tuple[int, ...]:
    """Take removed role names out of the SSO mapping rules of `config`, in place.

    A rule that then does nothing goes too; returns the positions of those rules. The settings
    have passed `access.oidc_settings`.
    """
    mapping = config.get("auth", {}).get("oidc", {}).get("role_mapping", {})
    if "rules" not in mapping or not removed:
        return ()
    kept, dropped = [], []
    for index, rule in enumerate(mapping["rules"]):
        rule["roles"] = [name for name in rule.get("roles", []) if name not in removed]
        if rule_has_effect(rule):
            kept.append(rule)
        else:
            dropped.append(index)
    mapping["rules"] = kept
    return tuple(dropped)


def _prepare_limits(candidate: dict, old: dict, env: UpdateEnvironment) -> None:
    """Resolve missing settings only when reached, in the same order as submitted values."""
    if "enable_lazy_loading" in candidate:
        storage.validate_lazy_loading(candidate["enable_lazy_loading"])
    elif "enable_lazy_loading" in old:
        candidate["enable_lazy_loading"] = old["enable_lazy_loading"]
    else:
        candidate["enable_lazy_loading"] = env.default_lazy_loading()

    if "max_file_size" in candidate:
        storage.validate_max_file_size(candidate["max_file_size"])
    else:
        candidate["max_file_size"] = old["max_file_size"] if "max_file_size" in old else env.resolve_max_file_size({})

    try:
        candidate["move_max_objects"] = env.resolve_move_max_objects(
            candidate if "move_max_objects" in candidate else old
        )
    except ValueError:
        raise ConfigUpdateError(400, "move_max_objects must be a positive integer") from None

    if "max_client_load" in candidate:
        candidate["max_client_load"] = storage.validate_max_client_load(candidate["max_client_load"])
    else:
        candidate["max_client_load"] = (
            old["max_client_load"] if "max_client_load" in old else env.resolve_max_client_load({})
        )

    storage.validate_ttl_settings(candidate, old, ceiling=env.PRESIGNED_URL_HARD_CEILING)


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


def _prepare_mcp_settings(candidate: dict, old: dict, env: UpdateEnvironment) -> None:
    for field in ("mcp_enabled", "mcp_disable_writes"):
        if field in candidate and not isinstance(candidate[field], bool):
            raise ConfigUpdateError(422, f"{field} must be boolean")
    if "mcp_text_extensions" in candidate:
        extensions = candidate["mcp_text_extensions"]
        if not isinstance(extensions, list) or not all(isinstance(ext, str) for ext in extensions):
            raise ConfigUpdateError(422, "mcp_text_extensions must be list of strings")
    storage.validate_mcp_limits(candidate, read_cap_in_range=env.access.read_cap_in_range)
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


# The settings whose range or form ASM 1.x didn't enforce in a file (`legacy_settings`).
_CARRIED_SETTINGS = (
    "max_file_size",
    "max_client_load",
    "preview_text_extensions",
    "upload_inline_extensions",
    "password_min_length",
    "password_min_uppercase",
    "password_min_lowercase",
    "password_min_digits",
    "password_min_special",
    "mcp_text_extensions",
    "mcp_global_max_read_bytes",
    "mcp_summary_max_keys",
    "mcp_summary_prefix_scan_pages",
    "mcp_list_page_size",
    "mcp_list_max_page_size",
)


def _prepare_settings(candidate: dict, old: dict, env: UpdateEnvironment, accepted: dict | None = None) -> None:
    """Every setting beside the roles and the sign-in: checked, normalized, omissions restored.

    A value that is the same in `accepted` is kept as it is: one that a 1.x file brought in must
    not stop an unrelated save.
    """
    accepted = accepted or {}
    kept = {
        name: candidate.pop(name)
        for name in _CARRIED_SETTINGS
        if name in candidate and name in accepted and same_json(candidate[name], accepted[name])
    }
    _check_settings(candidate, old, env)
    candidate.update(kept)


def _check_settings(candidate: dict, old: dict, env: UpdateEnvironment) -> None:
    try:
        _prepare_limits(candidate, old, env)
    except storage.InvalidLimitSetting as error:
        raise ConfigUpdateError(400, str(error)) from None
    _prepare_extensions(candidate, old)
    try:
        env.access.validate_policy_settings(candidate, old)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None
    try:
        _prepare_mcp_settings(candidate, old, env)
    except storage.InvalidLimitSetting as error:
        raise ConfigUpdateError(422, str(error)) from None


# Stand-ins for what a file omits, so that checking it reads no environment variable. Never stored.
_OMITTED_LIMITS = {"enable_lazy_loading": None, "max_file_size": None, "move_max_objects": 1, "max_client_load": None}


def normalize_file_settings(config: dict, env: UpdateEnvironment) -> None:
    """The rules of a save for the settings a file gives, in place. An omitted one stays omitted.

    Raises ValueError naming the setting.
    """
    prepared = dict(config)
    try:
        _prepare_settings(prepared, _OMITTED_LIMITS, env)
    except ConfigUpdateError as error:
        raise ValueError(error.detail) from None
    config.update({key: prepared[key] for key in config})


def require_roles(new: dict) -> None:
    if "roles" not in new:
        raise ConfigUpdateError(400, "Invalid config structure: 'roles' is required")


def prepare_update(
    new: dict, old: dict, env: UpdateEnvironment, *, compatible: bool, accepted: dict | None = None
) -> ConfigUpdate:
    """Prepare a save against one snapshot. A managed file has separate omission semantics.

    `accepted`: settings that are valid as they are (`_prepare_settings`).

    `compatible`: the stored configuration may still use private storage endpoints without an
    explicit list. The caller guards the connection of an approved SSE-C role
    (`enforce_web_authority`).
    """
    require_roles(new)
    old_roles = old.get("roles", [])
    old_names = {role["name"] for role in old_roles if role.get("name")}
    try:
        names = accounts.validate_role_names(new["roles"], old_names)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None
    try:
        candidate = merge_update(new, old, env)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    candidate.added_roles, candidate.removed_roles = role_name_changes(names, old, env.env_role_names())

    _prepare_settings(candidate, old, env, accepted)

    roles = candidate["roles"]
    try:
        # A second pass over the prepared roles: it changes nothing that the first one settled.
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
        env.check_roles_encryption(roles)
        env.check_changed_endpoints(roles, old_roles, compatible=compatible)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    return candidate


# --- Strict JSON ---------------------------------------------------------------------------


class _Refused(ValueError):
    """Refused inside a JSON hook; the text is safe to show."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _Refused("an object repeats a key")
    return result


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _Refused("a number is out of range")
    return value


def _refuse_constant(_name: str) -> None:
    raise _Refused("NaN and Infinity are not allowed")


def _decode_json(raw: bytes, max_nesting: int) -> tuple[Any, str | None]:
    """(value, None) or (None, problem). Never raises: decoder errors carry the whole document."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_float=_finite_float,
            parse_constant=_refuse_constant,
        )
    except _Refused as error:
        return None, str(error)
    except json.JSONDecodeError as error:
        return None, f"not valid JSON at line {error.lineno}, column {error.colno}"
    except RecursionError:
        return None, f"nested deeper than {max_nesting} levels"
    except ValueError:
        return None, "not valid UTF-8 JSON"
    return value, None


def _too_deep(value: Any, max_nesting: int) -> bool:
    level = [value]
    for _ in range(max_nesting + 1):
        level = [item for item in level if isinstance(item, (dict, list))]
        if not level:
            return False
        level = [child for item in level for child in (item.values() if isinstance(item, dict) else item)]
    return True


def parse_json(raw: bytes | str, *, max_bytes: int, require_object: bool = True, max_nesting: int = MAX_NESTING) -> Any:
    """The one reader of configuration JSON (documents, control records, single setting values).

    Refuses duplicate keys, non-finite numbers, trailing content, nesting over `max_nesting`
    levels and more than `max_bytes` of UTF-8. Raises DocumentError without any part of the input, also
    not through the exception's context.
    """
    data = raw.encode("utf-8", "surrogatepass") if isinstance(raw, str) else raw
    if len(data) > max_bytes:
        raise DocumentError("CONFIG_TOO_LARGE", f"larger than {max_bytes} bytes")
    value, problem = _decode_json(data, max_nesting)
    if problem is None and _too_deep(value, max_nesting):
        problem = f"nested deeper than {max_nesting} levels"
    if problem is None and require_object and not isinstance(value, dict):
        problem = "must be a JSON object"
    if problem is not None:
        raise DocumentError("CONFIG_INVALID_JSON", problem)
    return value


def same_json(left: Any, right: Any) -> bool:
    """Equal as JSON values: unlike `==`, `1`, `1.0` and `true` differ. Key order is ignored."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


# --- What never comes in, and never goes out -------------------------------------------------

# Computed by ASM for GET /api/config, or owned by the deployment: never stored intent.
_RUNTIME_SETTINGS = frozenset(
    {"auth_runtime", "configuration", "current_role", "data_dir", "generation", "is_read_only"}
)
_RUNTIME_ROLE_FIELDS = frozenset(
    {
        "available",
        "managed_by_env",
        "sse_approved",
        "sse_key_from_env",
        "sse_kms_key_id_set",
        "unavailable_code",
        "unavailable_reason",
    }
)
# Parts of the stored form and its control record.
_INTERNAL_SETTINGS = frozenset({"config", "control", "protection"})


def _envelope_path(value: Any, path: str) -> str | None:
    """Where a stored envelope (any object with an `encrypted` key) sits inside `value`."""
    if isinstance(value, dict):
        if "encrypted" in value:
            return path
        children = [(f"{path}.{key}", child) for key, child in value.items()]
    elif isinstance(value, list):
        children = [(f"{path}[{index}]", child) for index, child in enumerate(value)]
    else:
        return None
    return next((found for where, child in children if (found := _envelope_path(child, where))), None)


def refuse_internal_fields(config: dict) -> None:
    """Refuse runtime markers, envelopes, control and protection data in external settings."""
    for key in sorted((_RUNTIME_SETTINGS | _INTERNAL_SETTINGS) & config.keys()):
        raise DocumentError("CONFIG_RUNTIME_FIELD", f"{key} cannot be set")
    roles = config.get("roles")
    for index, role in enumerate(roles if isinstance(roles, list) else []):
        for key in sorted(_RUNTIME_ROLE_FIELDS & role.keys() if isinstance(role, dict) else ()):
            raise DocumentError("CONFIG_RUNTIME_FIELD", f"roles[{index}].{key} cannot be set")
    for key, value in config.items():
        if path := _envelope_path(value, key):
            raise DocumentError("CONFIG_RUNTIME_FIELD", f"{path} holds an encrypted value")


# --- Interchange form ------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True, eq=False)
class Interchange:
    """Settings read from outside, as schema 2 whatever the source version was."""

    config: dict = dataclasses.field(repr=False)
    legacy: bool = False
    redacted: bool = False
    # Redacted only: roles whose source had a KMS key ID that the file leaves out.
    hidden_kms_roles: tuple[str, ...] = ()
    # 1.x only: the settings whose effective value differs from the written one (`legacy_settings`).
    notes: tuple[str, ...] = ()


def _require_schema_version(value: Any) -> None:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise DocumentError("CONFIG_VERSION_UNSUPPORTED", f"schema_version must be {SCHEMA_VERSION}")


def _require_role_objects(config: dict) -> None:
    roles = config.get("roles")
    if not isinstance(roles, list):
        raise DocumentError("CONFIG_INVALID", "roles must be a list")
    for index, role in enumerate(roles):
        if not isinstance(role, dict):
            raise DocumentError("CONFIG_INVALID", f"roles[{index}] must be an object")
        for key in ROLE_SECRET_FIELDS:
            value = role.get(key)
            if not (value is None or isinstance(value, str) or (isinstance(value, dict) and "encrypted" in value)):
                raise DocumentError("CONFIG_INVALID", f"roles[{index}].{key} must be a string")


def convert_legacy(legacy: dict) -> dict:
    """A 1.x configuration as schema-2 settings (a private copy).

    In 1.x an empty `allowed_buckets` meant "all buckets"; schema 2 reads it as "no buckets",
    so `[]` becomes `null`. Computed fields an old client may have saved are dropped, and so is
    `data_dir`: only the deployment decides it, and location resolution reads it from the source.
    """
    config = {key: deepcopy(value) for key, value in legacy.items() if key not in _RUNTIME_SETTINGS}
    config.setdefault("roles", [])
    _require_role_objects(config)
    for role in config["roles"]:
        for key in _RUNTIME_ROLE_FIELDS & role.keys():
            del role[key]
    config["roles"] = read_legacy_bucket_lists(config["roles"])
    return config


def read_legacy_bucket_lists(roles: list) -> list:
    """The roles of a 1.x document with the schema-2 meaning of a bucket list: `[]` is every bucket.

    `roles` can be shared with the cache: it stays as it is, and so do the roles that need no change.
    """
    return [
        {**role, "allowed_buckets": None} if isinstance(role, dict) and role.get("allowed_buckets") == [] else role
        for role in roles
    ]


def parse_interchange(raw: bytes | str) -> Interchange:
    """Read an exported, applied or imported document; a missing version means the 1.x form."""
    document = parse_json(raw, max_bytes=MAX_INTERCHANGE_BYTES, max_nesting=_MAX_INTERCHANGE_NESTING)
    if "schema_version" not in document:
        config = convert_legacy(document)
        refuse_internal_fields(config)
        return Interchange(config, legacy=True)
    _require_schema_version(document.pop("schema_version"))
    redacted = document.pop("redacted", False)
    if type(redacted) is not bool:
        raise DocumentError("CONFIG_INVALID", "redacted must be true or false")
    _require_role_objects(document)
    hidden = _take_kms_markers(document["roles"]) if redacted else ()
    refuse_internal_fields(document)
    return Interchange(document, redacted=redacted, hidden_kms_roles=hidden)


def _take_kms_markers(roles: list[dict]) -> tuple[str, ...]:
    """Remove the marker a redacted export leaves for a KMS key ID; the names of those roles.

    Without it the missing ID reads as "the bucket's default key", a different encryption.
    """
    names = []
    for role in roles:
        if role.pop("sse_kms_key_id_set", False) is True and isinstance(role.get("name"), str):
            names.append(role["name"])
    return tuple(names)


def dump_interchange(config: dict, *, redacted: bool) -> str:
    """The export text of schema-2 settings. Redacted: without secret fields, and
    `sse_kms_key_id_set` where a KMS key ID was left out.

    A full export takes roles with opened secrets; an envelope left anywhere refuses the export.
    """
    if not redacted:
        refuse_internal_fields(config)
        return _export_text({"schema_version": SCHEMA_VERSION, **config})
    roles = [role for role in config["roles"] if isinstance(role, dict)]
    shown = [{key: role[key] for key in role if key not in ROLE_SECRET_FIELDS} for role in roles]
    config = {**config, "roles": shown}
    refuse_internal_fields(config)
    for role, source in zip(shown, roles, strict=True):
        if source.get("sse_kms_key_id") not in (None, ""):
            role["sse_kms_key_id_set"] = True
    return _export_text({"schema_version": SCHEMA_VERSION, "redacted": True, **config})


def _export_text(document: dict) -> str:
    text = json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False)
    # A lone surrogate (JSON accepts its escape) has no UTF-8 form: write it as an escape again.
    return re.sub(r"[\ud800-\udfff]", lambda match: f"\\u{ord(match[0]):04x}", text)


# --- Environment references ------------------------------------------------------------------

# The only fields of an operator-managed file that may name an environment variable.
_REFERENCE_FIELDS = ("access_key_id", *ROLE_SECRET_FIELDS)
_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _reference(value: Any) -> str | None:
    """The variable a whole value names: `${NAME}` and nothing around it."""
    match = _REFERENCE.fullmatch(value) if isinstance(value, str) else None
    return match[1] if match else None


def _reference_path(value: Any, path: str) -> str | None:
    if isinstance(value, dict):
        children = [(f"{path}.{key}" if path else str(key), child) for key, child in value.items()]
    elif isinstance(value, list):
        children = [(f"{path}[{index}]", child) for index, child in enumerate(value)]
    else:
        return path if _reference(value) else None
    return next((found for where, child in children if (found := _reference_path(child, where))), None)


def refuse_references(config: dict) -> None:
    """Settings for the database hold no reference: nothing there may read the environment."""
    if _reference_path(config, "") is not None:
        raise OperatorRefusal(
            "CONFIG_INTERPOLATION_FORBIDDEN",
            "This file contains environment references. Select managed mode, or explicitly export resolved "
            "credentials before importing it.",
        )


def resolve_references(config: dict, environ: Mapping[str, str]) -> tuple[dict, tuple[tuple[str, str], ...]]:
    """A managed file's settings with their credentials filled in, and the (role, field) of each one.

    A reference in any other place, or to a variable that is missing or empty, is refused.
    """
    config = deepcopy(config)
    resolved = []
    for index, role in enumerate(config["roles"]):
        for field in _REFERENCE_FIELDS:
            name = _reference(role.get(field))
            if name is None:
                continue
            if not environ.get(name):
                raise DocumentError("CONFIG_INVALID", f"roles[{index}].{field}: {name} is not set in the environment")
            role[field] = environ[name]
            resolved.append((str(role.get("name")), field))
    plain = {
        **config,
        "roles": [{key: role[key] for key in role if key not in _REFERENCE_FIELDS} for role in config["roles"]],
    }
    if path := _reference_path(plain, ""):
        raise DocumentError("CONFIG_INTERPOLATION_FORBIDDEN", f"{path} can't hold an environment reference")
    return config, tuple(resolved)


def secret_fields(config: dict) -> tuple[tuple[str, str], ...]:
    """(role, field) of every secret the settings hold, by name only."""
    return tuple(
        (str(role.get("name")), field)
        for role in config["roles"]
        if isinstance(role, dict)
        for field in ROLE_SECRET_FIELDS
        if role.get(field) not in (None, "")
    )


# --- The ASM 1.8 form ------------------------------------------------------------------------


def rollback_document(config: dict) -> dict:
    """Schema-2 settings with opened secrets as the config.json ASM 1.8 reads.

    1.8 reads an empty bucket list as "all buckets", so a role with No buckets has no 1.8 form.
    """
    refuse_internal_fields(config)
    closed = [role["name"] for role in config["roles"] if role.get("allowed_buckets") == []]
    if closed:
        raise OperatorRefusal(
            "CONFIG_INVALID",
            "ASM 1.8 cannot represent No buckets. Remove these roles or explicitly change their bucket access "
            f"before rollback.\nRoles: {', '.join(closed)}",
        )
    roles = [{**role, "allowed_buckets": role.get("allowed_buckets")} for role in config["roles"]]
    return {**deepcopy(config), "roles": deepcopy(roles)}


def dump_rollback(document: dict) -> str:
    return _export_text(document)


# --- Stored form -----------------------------------------------------------------------------

PROTECTION_FORMAT = 1


@dataclasses.dataclass(frozen=True, eq=False)
class Protection:
    """What `configuration.protection` keeps beside the settings. Opaque here."""

    key_check: str | None = dataclasses.field(default=None, repr=False)
    endpoint_exception_tag: str | None = dataclasses.field(default=None, repr=False)
    # Role name -> approval tag. A tag of the wrong type only leaves that role unapproved.
    sse_roles: dict[str, Any] = dataclasses.field(default_factory=dict, repr=False)


@dataclasses.dataclass(frozen=True, eq=False)
class StoredDocument:
    """The stored configuration. Treated as immutable: every change builds a new one."""

    config: dict = dataclasses.field(repr=False)
    protection: Protection = dataclasses.field(default_factory=Protection)


def _require_keys(value: Any, keys: set[str], where: str) -> None:
    if not isinstance(value, dict) or value.keys() != keys:
        raise DocumentError("CONFIG_INVALID", f"{where} must be an object with exactly {', '.join(sorted(keys))}")


def parse_stored(raw: bytes | str) -> StoredDocument:
    """Read the stored form. Only a broken structure is refused here; one bad role is not."""
    document = parse_json(raw, max_bytes=MAX_STORED_BYTES)
    _require_schema_version(document.get("schema_version"))
    _require_keys(document, {"schema_version", "config", "protection"}, "the stored document")
    config, protection = document["config"], document["protection"]
    if not isinstance(config, dict) or not isinstance(config.get("roles"), list):
        raise DocumentError("CONFIG_INVALID", "config must be an object with a list of roles")
    _require_keys(protection, {"format", "key_check", "endpoint_exception_tag", "sse_roles"}, "protection")
    if type(protection["format"]) is not int or protection["format"] != PROTECTION_FORMAT:
        raise DocumentError("CONFIG_VERSION_UNSUPPORTED", f"protection.format must be {PROTECTION_FORMAT}")
    for key in ("key_check", "endpoint_exception_tag"):
        if protection[key] is not None and not isinstance(protection[key], str):
            raise DocumentError("CONFIG_INVALID", f"protection.{key} must be a string or null")
    if not isinstance(protection["sse_roles"], dict):
        raise DocumentError("CONFIG_INVALID", "protection.sse_roles must be an object")
    return StoredDocument(
        config,
        Protection(protection["key_check"], protection["endpoint_exception_tag"], protection["sse_roles"]),
    )


def dump_stored(document: StoredDocument) -> str:
    """The text to store. Envelopes and tags this version can't read come out as they went in."""
    protection = document.protection
    text = json.dumps(
        {
            "schema_version": SCHEMA_VERSION,
            "config": document.config,
            "protection": {
                "format": PROTECTION_FORMAT,
                "key_check": protection.key_check,
                "endpoint_exception_tag": protection.endpoint_exception_tag,
                "sse_roles": protection.sse_roles,
            },
        },
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    parse_stored(text)  # never store what the next start would refuse (size, nesting, structure)
    return text


# --- Who may change what ---------------------------------------------------------------------


def _changed_keys(before: Any, after: Any, path: str) -> list[str]:
    """Paths of the keys of one block that differ; an absent key differs from any value."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return [] if same_json(before, after) else [path]
    return [
        f"{path}.{key}"
        for key in sorted(before.keys() | after.keys())
        if key not in before or key not in after or not same_json(before[key], after[key])
    ]


def changed_operator_settings(new: dict, old: dict) -> tuple[str, ...]:
    """Paths of the operator-only settings that differ: the SSO policy (`auth`) and `mcp_oauth`."""
    sso, apps = OPERATOR_KEYS
    before, after = old.get(sso, {}), new.get(sso, {})
    changed, nested = [], []
    if isinstance(before, dict) and isinstance(after, dict):
        # `oidc` key by key, so that the refusal names the setting.
        nested = _changed_keys(before.get("oidc", {}), after.get("oidc", {}), "auth.oidc")
        before = {key: value for key, value in before.items() if key != "oidc"}
        after = {key: value for key, value in after.items() if key != "oidc"}
    changed += [*_changed_keys(before, after, sso), *nested]
    changed += _changed_keys(old.get(apps, {}), new.get(apps, {}), apps)
    return tuple(changed)


def connection_fields(role: dict) -> dict:
    """Everything of a role but SSE_ROLE_EDITABLE_FIELDS, exactly as stored (not normalized)."""
    return {key: value for key, value in role.items() if key not in SSE_ROLE_EDITABLE_FIELDS}


def _same_or_both_empty(left: Any, right: Any) -> bool:
    def empty(value: Any) -> bool:
        return value is None or value == "" or value == []

    return (empty(left) and empty(right)) or same_json(left, right)


def _changed_role_fields(sent: dict, stored: dict, *, omissions_keep: bool = True) -> list[str]:
    """The fields of a stored role that a writer changes.

    A web save keeps what it merely omits; the console replaces a role as a whole and keeps
    omitted secrets only.
    """
    changed = []
    for key in sorted((sent.keys() | stored.keys()) - {"sse_kms_key_id_clear"}):
        value = sent.get(key)
        kept_secret = key in ROLE_SECRET_FIELDS and (
            value is None or (isinstance(value, str) and value.strip() in ("", _REDACTED_SECRET))
        )
        if kept_secret or (omissions_keep and key in (*_ROLE_SSE_FIELDS, "allow_delete") and key not in sent):
            continue
        # No bucket list and an empty one differ: every bucket against none.
        same = same_json if key == "allowed_buckets" else _same_or_both_empty
        if not same(value, stored.get(key)):
            changed.append(key)
    return changed


def _approved_role_edit(sent: dict, stored: dict) -> dict:
    """The stored role with only the editable fields taken from a web save.

    Copying the rest from the stored role keeps `null` versus absent, and so the approval.
    """
    for key in _changed_role_fields(sent, stored):
        if key not in SSE_ROLE_EDITABLE_FIELDS:
            raise DocumentError("CONFIG_OPERATOR_ONLY", f"role '{stored['name']}': {key} is part of an approved role")
    result = deepcopy(stored)
    for key in SSE_ROLE_EDITABLE_FIELDS:
        if key in sent:
            result[key] = deepcopy(sent[key])
        elif key != "allow_delete":  # an omitted delete permission is kept, as in every web save
            result.pop(key, None)
    return result


def _refuse_operator_settings(candidate: dict, stored: dict) -> None:
    for path in changed_operator_settings(candidate, stored):
        raise DocumentError("CONFIG_OPERATOR_ONLY", f"{path} is set by the operator")


def enforce_web_authority(candidate: dict, stored: dict, approved_roles: Collection[str]) -> None:
    """Refuse a web save that changes what only the operator may change (DocumentError).

    `candidate` is a private copy after `preserve_auth_fields` and `preserve_role_secrets`, so
    omitted values are already filled in; run this last, or a later step could change a connection
    it restored. `approved_roles` comes from `protection.web_locked_roles`. An approved SSE-C role is replaced by its stored definition plus the fields a web
    admin may edit; deleting it, or creating a role under a new name, stays allowed.
    """
    _refuse_operator_settings(candidate, stored)
    existing = {role.get("name"): role for role in stored["roles"] if isinstance(role, dict)}
    candidate["roles"] = [
        _approved_role_edit(role, existing[role["name"]]) if role.get("name") in approved_roles else role
        for role in candidate["roles"]
    ]


def editable_role(stored: dict) -> dict:
    """A stored role as an administrator may see it and send it back, also one that can't be used.

    Without secrets, and without what no client may send: runtime markers and misplaced envelopes.
    """
    return {
        key: deepcopy(value)
        for key, value in stored.items()
        if key not in (*ROLE_SECRET_FIELDS, *_RUNTIME_ROLE_FIELDS, "sse_kms_key_id_clear")
        and _envelope_path(value, key) is None
    }


def _as_schema_2(sent: dict, stored_roles: list[dict]) -> dict:
    """The settings of a save (a private copy) without the version it declares.

    A client that declares none speaks 1.x, where an empty bucket list means every bucket. It may
    not save a role that allows none: it would open the role without anybody asking for that.
    """
    if "schema_version" in sent:
        config = deepcopy(sent)
        _require_schema_version(config.pop("schema_version"))
        redacted = config.pop("redacted", False)
        if type(redacted) is not bool:
            raise ConfigUpdateError(400, "redacted must be true or false")
        if redacted:
            _take_kms_markers(config["roles"])  # an omitted key ID is kept anyway
        return config
    closed = {role["name"] for role in stored_roles if role.get("allowed_buckets") == []}
    for role in sent["roles"]:
        if role["name"] in closed and role.get("allowed_buckets") in (None, []):
            raise DocumentError("CONFIG_VERSION_REQUIRED", f"role '{role['name']}' would allow every bucket")
    return convert_legacy(sent)


def prepare_web_publication(
    new: dict,
    stored: dict,
    env: UpdateEnvironment,
    *,
    unavailable: Collection[str],
    locked: Collection[str],
    compatible: bool,
) -> ConfigUpdate:
    """The settings a web save publishes over the stored ones, secrets still in their envelopes.

    `new` is what the client sent, with or without a `schema_version` (`_as_schema_2`). `unavailable` names the stored roles that can't be used now. Sent back unchanged, such a role
    is carried over exactly as stored, without validation (`editable_role` is what a client sees of it): a lost key, a damaged definition or a
    role without its secret never blocks an unrelated save. Every other role must be usable.
    The grants to prune are the publisher's own business. `locked` is
    `protection.web_locked_roles`, `compatible` that of `prepare_update`. Raises ConfigUpdateError
    for invalid input and DocumentError for what a web admin may not send.
    """
    require_roles(new)
    refuse_references(new)
    old = _with_named_roles(stored)
    sent = _external_settings(new, old, env, from_client=True)
    try:
        _refuse_operator_settings(preserve_auth_fields(sent, old), old)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    update = _prepare_publication(sent, old, env, unavailable, old, compatible=compatible, accepted=old)
    # Removing a role takes it out of the SSO rules (`merge_update`): that change is not the client's.
    expected = deepcopy(old)
    kept = env.env_role_names() | {role.get("name") for role in update["roles"]}
    drop_role_references(expected, {role.get("name") for role in old["roles"]} - kept, env.access.rule_has_effect)
    enforce_web_authority(update, expected, locked)
    update["roles"] = without_env_roles(update["roles"], env.env_role_names(), old["roles"])
    return update


def prepare_console_publication(
    new: dict,
    stored: dict,
    env: UpdateEnvironment,
    *,
    unavailable: Collection[str],
    defaults: dict,
    compatible: bool,
    carried: dict | None = None,
) -> ConfigUpdate:
    """The settings an operator's file publishes: it replaces the stored ones as a whole.

    An omitted (or null) optional setting takes its documented default, an omitted role goes, an
    omitted role field is absent. Only a secret that is left out, blank or redacted is kept, for a
    role of the same name. `carried`: the settings of a 1.x file, which keep the value 1.8 used.
    The other arguments and the errors are those of `prepare_web_publication`.
    """
    require_roles(new)
    refuse_references(new)
    old = _with_named_roles(stored)
    sent = _external_settings(new, old, env)
    optional = {key: deepcopy(value) for key, value in defaults.items() if key != "roles"}
    sent = {**optional, **{key: value for key, value in sent.items() if value is not None or key not in optional}}
    # What a whole replacement may take from a stored role: its secrets, and the endpoint it already used.
    inherited = ("name", "type", "endpoint_url", *ROLE_SECRET_FIELDS)
    baseline = {**sent, "roles": [{key: role[key] for key in inherited if key in role} for role in old["roles"]]}
    update = _prepare_publication(
        sent,
        old,
        env,
        unavailable,
        baseline,
        compatible=compatible,
        accepted={**old, **(carried or {})},
        omissions_keep=False,
    )
    existing = {role["name"]: role for role in old["roles"]}
    update["roles"] = [_with_stored_connection(role, existing.get(role["name"])) for role in update["roles"]]
    update["roles"] = without_env_roles(update["roles"], env.env_role_names(), old["roles"])
    return update


def _with_stored_connection(role: dict, stored: dict | None) -> dict:
    """A role whose connection didn't change keeps the stored spelling (`null` or absent), so its approval."""
    if stored is None or any(
        not same_json(role.get(key), stored.get(key))
        for key in (role.keys() | stored.keys()) - SSE_ROLE_EDITABLE_FIELDS
    ):
        return role
    return connection_fields(stored) | {key: role[key] for key in SSE_ROLE_EDITABLE_FIELDS if key in role}


def _with_named_roles(stored: dict) -> dict:
    """What has no name can't be sent back: a save removes it, like every role it leaves out."""
    old = deepcopy(stored)
    old["roles"] = [role for role in old["roles"] if isinstance(role, dict) and isinstance(role.get("name"), str)]
    return old


def _external_settings(new: dict, old: dict, env: UpdateEnvironment, *, from_client: bool = False) -> dict:
    """A private copy of sent settings without environment roles, refused when their shape is wrong.

    `from_client`: they may still declare a version, or be in the 1.x form. A file is already read.
    """
    try:
        _require_role_objects(new)
        names = accounts.validate_role_names(
            new["roles"], {role["name"] for role in old["roles"]} | env.env_role_names()
        )
    except DocumentError as error:
        raise ConfigUpdateError(400, error.reason) from None
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None
    try:
        sent = _as_schema_2(new, old["roles"]) if from_client else deepcopy(new)
        # First: an environment role comes back with the markers GET added to it.
        sent["roles"] = _drop_env_roles_from_update(sent["roles"], env.env_bootstrap())
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    refuse_internal_fields(sent)
    for name, count in Counter(role["name"] for role in sent["roles"]).items():
        if count > 1:
            raise ConfigUpdateError(400, f"Duplicate role name: {name!r}")
    for name, count in Counter(role["name"] for role in old["roles"]).items():
        if count > 1 and name in names:
            # Neither definition (and secret) may win by its position.
            raise ConfigUpdateError(422, f"role '{name}' is stored more than once; delete it, then add it again")
    return sent


def _prepare_publication(
    sent: dict,
    old: dict,
    env: UpdateEnvironment,
    unavailable: Collection[str],
    baseline: dict,
    *,
    compatible: bool,
    accepted: dict,
    omissions_keep: bool = True,
) -> ConfigUpdate:
    """Validate `sent` over the stored settings `old`; `baseline` is what its omissions fall back to."""
    existing = {role["name"]: role for role in old["roles"]}
    carried = {
        index: existing[role["name"]]
        for index, role in enumerate(sent["roles"])
        if role["name"] in unavailable
        and role["name"] in existing
        and not role.get("sse_kms_key_id_clear")
        and not _changed_role_fields(role, editable_role(existing[role["name"]]), omissions_keep=omissions_keep)
    }
    carried_names = {role["name"] for role in carried.values()}
    old_roles, kept_secrets = _hide_stored_secrets([r for r in baseline["roles"] if r["name"] not in carried_names])
    update = prepare_update(
        {**sent, "roles": [role for index, role in enumerate(sent["roles"]) if index not in carried]},
        {**baseline, "roles": old_roles},
        env,
        compatible=compatible,
        accepted=accepted,
    )
    for role in update["roles"]:
        # Not carried, so new or changed: it must be usable once its stored secret can be read. The
        # secret's placeholder still stands in for it here; an SSE-C approval comes later.
        if problem := role_settings_problem(role):
            raise ConfigUpdateError(422, f"role '{role['name']}': {problem}")
        for field in ROLE_SECRET_FIELDS:
            if role.get(field) in kept_secrets:
                role[field] = deepcopy(kept_secrets[role[field]])
    prepared = iter(update["roles"])
    update["roles"] = [
        deepcopy(carried[index]) if index in carried else next(prepared) for index in range(len(sent["roles"]))
    ]
    for index, problem in enumerate(stored_role_problems(update["roles"])):
        if problem is not None and index not in carried:
            raise ConfigUpdateError(422, f"role '{update['roles'][index]['name']}': {problem}")
    return update


def replace_setting(config: dict, path: str, value: Any) -> dict:
    """The settings with one operator setting (`/mcp_oauth`, `/mcp_oauth/<key>`, ...) replaced.

    The caller has checked the path and validates the result.
    """
    result = deepcopy(config)
    *parents, key = path.strip("/").split("/")
    target = result
    for parent in parents:
        target = target.setdefault(parent, {})
        if not isinstance(target, dict):
            raise DocumentError("CONFIG_INVALID", f"{parent} must be an object")
    target[key] = deepcopy(value)
    refuse_internal_fields(result | {"roles": []})
    return result


def _hide_stored_secrets(roles: list[dict]) -> tuple[list[dict], dict[str, Any]]:
    """Copies of stored roles with a random text in place of each secret, and what each text stands for.

    The validators of a save expect text where the stored form has an envelope, and a kept secret
    must come out byte for byte, readable or not. No client can send the random text.
    """
    hidden: dict[str, Any] = {}
    copies = []
    for role in roles:
        copy = deepcopy(role)
        for field in ROLE_SECRET_FIELDS:
            if copy.get(field) not in (None, ""):
                text = f"stored-{uuid.uuid4().hex}"
                hidden[text] = copy[field]
                copy[field] = text
        copies.append(copy)
    return copies, hidden


# --- One bad stored role never takes the document down ---------------------------------------


def unavailable_role(stored: dict) -> dict:
    """What callers see of a stored role that can't be used: its name, so grants to it survive.

    No connection field and a type no client exists for: a role whose key ID or approval is
    unreadable must never work with less protection, or with the host's own credentials.
    """
    role = {"name": stored["name"], "type": "unavailable"}
    if isinstance(stored.get("description"), str):
        role["description"] = stored["description"]
    if type(stored.get("allow_delete")) is bool:
        role["allow_delete"] = stored["allow_delete"]
    try:
        role["allowed_buckets"] = accounts.validate_allowed_buckets(stored.get("allowed_buckets"))
    except ValueError:
        role["allowed_buckets"] = []
    return role


def stored_role_problems(roles: list) -> list[str | None]:
    """Per stored role, why it can't be used (safe text), from its structure alone.

    Duplicate names and SSE-C roles that share a key variable disable every participant: no
    arbitrary winner is picked.
    """
    named = [role for role in roles if isinstance(role, dict) and isinstance(role.get("name"), str)]
    names = Counter(role["name"] for role in named)
    variables = Counter(
        role["sse_customer_key_env"]
        for role in named
        if role.get("sse_type") == "SSE-C" and isinstance(role.get("sse_customer_key_env"), str)
    )

    def problem(role: Any) -> str | None:
        if not isinstance(role, dict):
            return "the role is not an object"
        if not isinstance(role.get("name"), str) or not role["name"]:
            return "the role has no name"
        if not isinstance(role.get("type"), str):
            return "type is missing"
        if names[role["name"]] > 1:
            return "another role has the same name"
        for key in sorted((_RUNTIME_ROLE_FIELDS | {"sse_kms_key_id_clear"}) & role.keys()):
            return f"{key} is not a stored field"
        for key, value in role.items():
            if key not in ROLE_SECRET_FIELDS and (path := _envelope_path(value, key)):
                return f"{path} holds an encrypted value"
        variable = role.get("sse_customer_key_env")
        if role.get("sse_type") == "SSE-C" and isinstance(variable, str) and variables[variable] > 1:
            return "another SSE-C role uses the same key variable"
        return None

    return [problem(role) for role in roles]


UNUSABLE_ENDPOINT = (
    "the role can't be approved until its endpoint_url is corrected: it must be an http:// or https:// URL with a "
    "plain host name or IP address, without credentials, query or fragment"
)


def role_endpoint(role: dict) -> Any:
    """Where a role's requests go: its exact endpoint URL, or `aws`. For comparison only, never for output."""
    return role.get("endpoint_url") or "aws"


def shown_endpoint(role: dict) -> str:
    """`role_endpoint` for output. It differs only when the URL can't be used, and may hold a credential."""
    return accounts.displayed_endpoint(role["endpoint_url"]) if role.get("endpoint_url") else "aws"


def endpoint_may_hold_credentials(role: dict) -> bool:
    """The stored URL has a part no role can use: a user name, password, query or fragment."""
    url = role.get("endpoint_url")
    return isinstance(url, str) and bool(re.search("[@?#]", url)) and shown_endpoint(role) != url


def roles_exposing_credentials(roles: list[dict]) -> tuple[str, ...]:
    """The roles whose endpoint URL may show a credential in a redacted export.

    The export keeps the URL as stored: a changed one would change the role when the file is applied.
    """
    return tuple(str(role.get("name")) for role in roles if endpoint_may_hold_credentials(role))


def role_settings_problem(role: dict) -> str | None:
    """Why a role with opened secrets can't be used: its connection, encryption or bucket settings."""
    if problem := accounts.role_definition_problem(role):
        return problem
    try:
        storage.check_encryption_fields(role)
        storage.check_key_variable(role, from_env=False)
        accounts.validate_allowed_buckets(role.get("allowed_buckets"))
    except ValueError as error:
        return str(error)
    return None
