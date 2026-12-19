"""Public application API for the Access context."""

from another_s3_manager.access import service as _service
from another_s3_manager.access.errors import (
    CURRENT_ACCOUNT_DENIALS,
    AccessDenied,
    AuthenticationError,
    ConfigurationChanged,
    InvalidUsername,
    OAuthError,
    TokenError,
)
from another_s3_manager.access.oidc import (
    consume_login_transaction,
    find_identity,
)
from another_s3_manager.access.oidc.discovery import discovery_for
from another_s3_manager.access.oidc.settings import oidc_settings, rule_has_effect
from another_s3_manager.access.oidc.transactions import (
    TX_COOKIE_PREFIX,
    CookieOperation,
    OidcCompletion,
    OidcStart,
    transaction_cookie_name,
)
from another_s3_manager.access.passwords import (
    hash_password,
    pwd_context,
    validate_policy_settings,
    verify_password,
)
from another_s3_manager.access.policies import (
    DEFAULT_TOKEN_READ_BYTES,
    MAX_READ_BYTES_CEILING,
    allows_every_bucket,
    allows_no_bucket,
    deletion_allowed,
    deletion_disabled,
    effective_allowed_roles,
    effective_read_cap,
    personal_tokens_policy,
    read_cap_in_range,
)
from another_s3_manager.access.principal import (
    BearerAuthentication,
    Principal,
    account_identity,
)
from another_s3_manager.access.service import (
    PASSWORD_CHANGE_REQUIRED,
    PAT_NOT_ALLOWED,
    PAT_NOT_ALLOWED_MESSAGE,
    allowed_roles,
    authenticate_bearer,
    authenticate_local,
    authenticate_mcp_bearer,
    authenticate_session,
    change_own_password,
    check_ban,
    complete_oidc_login,
    create_account_token,
    decide_authorization,
    delete_account,
    disconnect_app,
    exchange_token,
    link_sso_merge,
    link_sso_pending,
    list_account_tokens,
    list_all_account_tokens,
    list_connected_apps,
    local_login_allowed,
    managed_by_sso,
    mcp_access_summary,
    mcp_oauth_root_paths,
    mcp_oauth_setting_names,
    mcp_oauth_settings,
    mcp_resource_metadata_url,
    oauth_metadata,
    oidc_runtime,
    oidc_startup,
    pat_allowed,
    principal_for,
    read_authorization_request,
    record_login_attempt,
    recover_local_account,
    recovery_password_policy,
    recovery_target_identity,
    require_bucket,
    require_current_admin,
    require_destructive,
    require_not_deletion_disabled,
    require_password_current,
    require_recovery_password,
    require_role,
    require_role_name,
    require_transfer,
    require_write,
    revoke_account_token,
    revoke_oauth_token,
    session_identity,
    session_token_is_wellformed,
    sso_link_candidates,
    sso_link_preview,
    sso_links_for_admin,
    start_authorization,
    start_oidc_login,
    unlink_sso,
    update_account,
    update_account_token,
    validate_role_grants,
    write_recovery_password,
)
from another_s3_manager.access.sessions import (
    create_access_token,
    decode_session_payload,
    generate_csrf_token,
    get_jwt_secret_key,
    issue_session,
    validate_lifetime_minutes,
)
from another_s3_manager.access.tokens import count_active_tokens
from another_s3_manager.access.users import (
    admin_password_is_default,
    admin_password_set_via,
    adopt_legacy_accounts,
    ban_user,
    check_startup_issuer,
    count_role_assignments,
    prune_role_grants,
    prune_role_grants_in_transaction,
    reset_admin_password,
    retry_on_configuration_change,
    role_grants_lock,
    startup_roles,
    stored_name_problem,
    unban_user,
    validate_new_username,
)


def require_delete(role_name: str | None, config: dict) -> None:
    """Delegate the public deletion gate to the application service."""
    _service.require_delete(role_name, config)


__all__ = [
    "adopt_legacy_accounts",
    "InvalidUsername",
    "stored_name_problem",
    "validate_new_username",
    "check_startup_issuer",
    "startup_roles",
    "TokenError",
    "count_active_tokens",
    "create_account_token",
    "list_account_tokens",
    "list_all_account_tokens",
    "revoke_account_token",
    "update_account_token",
    "validate_role_grants",
    "update_account",
    "delete_account",
    "change_own_password",
    "issue_session",
    "validate_lifetime_minutes",
    "AccessDenied",
    "allowed_roles",
    "allows_every_bucket",
    "allows_no_bucket",
    "deletion_allowed",
    "deletion_disabled",
    "effective_allowed_roles",
    "require_role_name",
    "require_bucket",
    "require_delete",
    "require_destructive",
    "require_not_deletion_disabled",
    "require_role",
    "require_transfer",
    "require_write",
    "AuthenticationError",
    "Principal",
    "BearerAuthentication",
    "account_identity",
    "hash_password",
    "validate_policy_settings",
    "verify_password",
    "pwd_context",
    "get_jwt_secret_key",
    "generate_csrf_token",
    "create_access_token",
    "decode_session_payload",
    "authenticate_session",
    "authenticate_bearer",
    "authenticate_local",
    "principal_for",
    "session_token_is_wellformed",
    "check_ban",
    "ban_user",
    "unban_user",
    "record_login_attempt",
]

__all__ += ["find_identity", "consume_login_transaction"]

__all__ += ["CURRENT_ACCOUNT_DENIALS"]

__all__ += ["reset_admin_password"]


__all__ += ["count_role_assignments", "mcp_oauth_setting_names", "oidc_settings", "role_grants_lock"]


__all__ += [
    "start_oidc_login",
    "complete_oidc_login",
    "oidc_runtime",
    "oidc_startup",
    "managed_by_sso",
    "local_login_allowed",
    "recover_local_account",
    "recovery_password_policy",
    "require_recovery_password",
    "recovery_target_identity",
    "session_identity",
    "discovery_for",
]


__all__ += [
    "prune_role_grants",
    "prune_role_grants_in_transaction",
    "admin_password_is_default",
    "admin_password_set_via",
]
__all__ += ["MAX_READ_BYTES_CEILING", "DEFAULT_TOKEN_READ_BYTES", "effective_read_cap", "read_cap_in_range"]

__all__ += ["OidcStart", "OidcCompletion", "CookieOperation", "TX_COOKIE_PREFIX", "transaction_cookie_name"]

__all__ += ["PASSWORD_CHANGE_REQUIRED", "require_password_current"]
__all__ += [
    "rule_has_effect",
    "sso_links_for_admin",
    "sso_link_preview",
    "sso_link_candidates",
    "link_sso_merge",
    "link_sso_pending",
    "unlink_sso",
]
__all__ += ["PAT_NOT_ALLOWED", "PAT_NOT_ALLOWED_MESSAGE", "pat_allowed", "personal_tokens_policy"]
__all__ += [
    "OAuthError",
    "authenticate_mcp_bearer",
    "start_authorization",
    "read_authorization_request",
    "decide_authorization",
    "exchange_token",
    "revoke_oauth_token",
    "list_connected_apps",
    "disconnect_app",
    "oauth_metadata",
    "mcp_oauth_settings",
    "mcp_resource_metadata_url",
    "mcp_oauth_root_paths",
    "mcp_access_summary",
]
__all__ += [
    "ConfigurationChanged",
    "require_current_admin",
    "retry_on_configuration_change",
    "write_recovery_password",
]
