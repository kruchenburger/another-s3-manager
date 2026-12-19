import type { AppConfig, AppRole } from "@/types/api";

/**
 * A role without the markers GET adds to it: the server never stores them. Everything else
 * goes back as received, also of a role that can't be used now.
 */
function writableRole({
  sse_kms_key_id_set: _set,
  sse_key_from_env: _fromEnv,
  available: _available,
  unavailable_code: _code,
  unavailable_reason: _reason,
  sse_approved: _approved,
  ...role
}: AppRole): AppRole {
  return role;
}

/**
 * Strip derived/runtime fields the backend adds to GET /api/config responses
 * but does NOT expect on POST. Notably:
 *   - `data_dir`: response is the resolved current value; persisting it would
 *     latch the path into config.json and override env-var resolution on
 *     future deployments (constants.py:get_data_dir falls back to config).
 *   - `current_role`: response-only, computed per-request from per-user perms.
 *   - `is_read_only`: filesystem capability check, never config data.
 *   - roles with `managed_by_env`: synthesized from environment variables.
 *   - with `schema_version: 2`: the state of the configuration and of each role.
 *     The version itself is sent, so an empty bucket list means "no buckets".
 *
 * The save payload is built via explicit allowlist for the same reason
 * (a contract inherited from the pre-Phase-7 vanilla admin page).
 */
export function toWritableConfig(config: AppConfig): AppConfig {
  return {
    // Roles set by environment variables are read-only and never persisted:
    // the server re-adds them on every read, so a save leaves them out.
    ...(config.schema_version === 2 ? { schema_version: 2 } : {}),
    roles: config.roles.filter((r) => !r.managed_by_env).map(writableRole),
    ...(config.auth !== undefined ? { auth: config.auth } : {}),
    ...(config.mcp_oauth !== undefined ? { mcp_oauth: config.mcp_oauth } : {}),
    enable_lazy_loading: config.enable_lazy_loading,
    max_file_size: config.max_file_size,
    max_client_load: config.max_client_load,
    disable_deletion: config.disable_deletion,
    preview_text_extensions: config.preview_text_extensions,
    upload_inline_extensions: config.upload_inline_extensions,
    password_min_length: config.password_min_length,
    password_min_uppercase: config.password_min_uppercase,
    password_min_lowercase: config.password_min_lowercase,
    password_min_digits: config.password_min_digits,
    password_min_special: config.password_min_special,
    // Presigned URL TTL settings.
    presigned_url_default_ttl: config.presigned_url_default_ttl,
    presigned_url_max_ttl: config.presigned_url_max_ttl,
    // MCP server settings.
    // NOTE: mcp_global_max_read_bytes is in BYTES, not MB. SettingsPage edits
    // an MB-converted shadow field (mcp_global_max_read_bytes_mb) and converts
    // back to bytes before save. Any other caller of toWritableConfig that
    // wants to override this field MUST do the same conversion — passing the
    // raw MB value would silently shrink the cap by 1024×.
    mcp_enabled: config.mcp_enabled,
    mcp_disable_writes: config.mcp_disable_writes,
    mcp_text_extensions: config.mcp_text_extensions,
    mcp_global_max_read_bytes: config.mcp_global_max_read_bytes,
    // Big-bucket ergonomics (2026-07-12): plain key counts, no unit conversion.
    mcp_summary_max_keys: config.mcp_summary_max_keys,
    mcp_summary_prefix_scan_pages: config.mcp_summary_prefix_scan_pages,
    mcp_list_page_size: config.mcp_list_page_size,
    mcp_list_max_page_size: config.mcp_list_max_page_size,
  };
}

/**
 * What GET would answer right after a successful save: the saved document under the version
 * the server gave it. The page goes on from it without waiting for another request.
 * `previous` supplies what a save never carries. Typed secrets are left out, as in GET.
 */
export function publishedConfig(
  previous: AppConfig,
  saved: AppConfig,
  generation: string,
): AppConfig {
  const before = new Map(previous.roles.map((role) => [role.name, role]));
  return {
    ...previous,
    ...saved,
    generation,
    roles: [
      ...previous.roles.filter((role) => role.managed_by_env),
      ...saved.roles.map((role) => publishedRole(before.get(role.name), role)),
    ],
  };
}

function publishedRole(before: AppRole | undefined, saved: AppRole): AppRole {
  if (
    before &&
    JSON.stringify(writableRole(before)) === JSON.stringify(saved)
  ) {
    return before;
  }
  const {
    secret_access_key: _secret,
    sse_kms_key_id,
    sse_kms_key_id_clear,
    ...role
  } = saved;
  const keyIdKept =
    before?.sse_kms_key_id_set === true && sse_kms_key_id_clear !== true;
  return {
    ...role,
    ...(role.sse_type === "SSE-KMS" && (sse_kms_key_id || keyIdKept)
      ? { sse_kms_key_id_set: true }
      : {}),
    ...(before?.sse_key_from_env ? { sse_key_from_env: true } : {}),
    // The server accepts a new or changed role only when it can be used.
    available: true,
    sse_approved: before?.sse_approved ?? false,
  };
}
