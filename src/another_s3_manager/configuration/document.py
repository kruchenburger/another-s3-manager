"""Pure rules over configuration documents: what a save may omit, change and publish.

Nothing here reads a file, the database or the process environment. Access rules, setting
resolvers and environment-dependent checks arrive through `UpdateEnvironment`.
"""

import logging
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
    def resolve_max_client_load(self, config: dict, /) -> int: ...
    def resolve_move_max_objects(self, config: dict, /) -> int: ...
    def check_sse_managed_roles(self, new_roles: list, old_roles: list, /) -> None: ...
    def check_roles_encryption(self, roles: list, /) -> None: ...
    def check_changed_endpoints(self, roles: list, old_roles: list, /) -> None: ...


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


class ConfigUpdateError(Exception):
    """A rejected settings update with the original API status and public reason."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# Role fields whose values are secrets: hidden from GET /api/config (and logs), accepted
# back as missing, empty or redacted, and preserved on blank. The one list for all three.
ROLE_SECRET_FIELDS = ("secret_access_key", "sse_kms_key_id")


# The secret placeholder a client may send back for a secret it was never shown.
_REDACTED_SECRET = "***REDACTED***"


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
    """Validate bucket lists on a private copy of file roles before publication."""
    for role in roles:
        if not isinstance(role, dict) or "allowed_buckets" not in role:
            continue
        try:
            role["allowed_buckets"] = accounts.validate_allowed_buckets(role["allowed_buckets"])
        except ValueError as error:
            raise ValueError(f"role '{role.get('name')}': {error}") from None


def check_env_role_conflicts(config: Dict[str, Any], report: accounts.EnvBootstrap) -> None:
    """A file role may not share a name with an environment role, except the untouched placeholder."""
    names = {role["name"] for role in report.roles}
    if not names:
        return
    for role in config.get("roles", []) or []:
        if isinstance(role, dict) and role.get("name") in names and role != DEFAULT_ROLE_PLACEHOLDER:
            raise ConfigInvalid(
                f"role '{role['name']}' is defined in config.json and by environment variables "
                f"({report.source_of(role['name'])}); rename or remove one"
            )


def with_env_roles(config: Dict[str, Any], report: accounts.EnvBootstrap) -> Dict[str, Any]:
    """A private copy of the file config with environment roles first and a yielded placeholder removed."""
    result = deepcopy(config)
    if not report.roles:
        return result
    check_env_role_conflicts(result, report)
    names = {role["name"] for role in report.roles}
    file_roles = [role for role in result.get("roles", []) or [] if role.get("name") not in names]
    result["roles"] = list(report.roles) + file_roles
    return result


def without_env_roles(roles: list, env_names: frozenset[str], stored_roles: list) -> list:
    """Save-side strip of environment roles that keeps the untouched `Default` placeholder.

    The placeholder is only hidden while an environment role named `Default` is active
    (the conflict check allows it); keeping it in the file means turning compatibility off
    later gives `Default`, and its users' grants, back. The SPA never sends it (it can't see
    it), so it is carried over from the file as it stands.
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
            del role["sse_kms_key_id"]
        if "sse_customer_key_env" in kept and role.get("sse_type") != "SSE-C":
            del role["sse_customer_key_env"]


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


def merge_update(new: dict, old: dict, env: UpdateEnvironment) -> ConfigUpdate:
    """Validate updates and clean mappings without writing effective defaults."""
    result = preserve_auth_fields(new, old)
    _require_file_managed_email_linking(result, old)
    _require_file_managed_mcp_oauth(result, old)
    env_names = env.env_role_names()
    old_file_roles = [r for r in old.get("roles", []) if r.get("name") not in env_names]
    if "roles" not in result:
        result["roles"] = deepcopy(old_file_roles)
    result["roles"] = _drop_env_roles_from_update(result["roles"], env.env_bootstrap())
    normalize_allowed_buckets(result["roles"])
    merge_role_security_fields(result["roles"], old_file_roles)
    env.access.oidc_settings(result)
    removed = {r.get("name") for r in old_file_roles} - {r.get("name") for r in result["roles"]}
    mapping = result.get("auth", {}).get("oidc", {}).get("role_mapping", {})
    diagnostics = []
    if "rules" in mapping and removed:
        kept = []
        for index, rule in enumerate(mapping["rules"]):
            rule["roles"] = [name for name in rule.get("roles", []) if name not in removed]
            if env.access.rule_has_effect(rule):
                kept.append(rule)
            else:
                diagnostics.append(index)
        mapping["rules"] = kept
    env.access.oidc_settings(result)
    result.removed_mapping_rules = tuple(diagnostics)
    return result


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


def require_roles(new: dict) -> None:
    if "roles" not in new:
        raise ConfigUpdateError(400, "Invalid config structure: 'roles' is required")


def prepare_update(new: dict, old: dict, env: UpdateEnvironment) -> ConfigUpdate:
    """Prepare a POST against one snapshot. File reload has separate omission semantics."""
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

    try:
        _prepare_limits(candidate, old, env)
    except storage.InvalidLimitSetting as error:
        raise ConfigUpdateError(400, str(error)) from None
    _prepare_extensions(candidate, old)
    try:
        env.access.validate_policy_settings(candidate, old)
    except ValueError as error:
        raise ConfigUpdateError(400, str(error)) from None

    roles = candidate["roles"]
    try:
        _prepare_mcp_settings(candidate, old, env)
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
        env.check_sse_managed_roles(roles, old_roles)
        env.check_roles_encryption(roles)
        env.check_changed_endpoints(roles, old_roles)
    except ValueError as error:
        raise ConfigUpdateError(422, str(error)) from None
    return candidate
