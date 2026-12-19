export type Theme = "light" | "dark" | "auto";

export interface MoveItem {
  path: string;
  kind: "file" | "folder";
  new_name?: string;
}
export interface MoveRequest {
  items: MoveItem[];
  destination: string;
}
export interface MoveStartRequest extends MoveRequest {
  plan_fingerprint: string;
  operation_id: string;
}
export interface MoveFailure {
  code: string;
  message: string;
  phase: string;
  key: string | null;
}
export interface MovePreflight {
  plan_fingerprint: string;
  objects: number;
  bytes: number;
  largest: number;
  conflicts: MoveFailure[];
  blocked_reason: string | null;
}
export type MoveState =
  | "running"
  | "done"
  | "done_with_warnings"
  | "failed_copy"
  | "failed_delete"
  | "cancelled_access";
export interface MoveJob {
  delete_started?: boolean;
  job_id: string;
  state: MoveState;
  phase: string;
  done: number;
  total: number;
  bytes_done: number;
  bytes_total: number;
  removed: number;
  failures: MoveFailure[];
  failures_total: number;
  failures_stored: number;
  failures_offset: number;
  next_failures_offset: number | null;
  result: Record<string, number>;
}
export interface MoveCleanup {
  removed: number;
  remaining: number;
  stopped_reason: string | null;
  failures: MoveFailure[];
}

export interface User {
  username: string;
  is_admin: boolean;
}

export interface MeResponse {
  auth_source?: "local" | "oidc";
  managed_by_sso?: boolean;
  session_identity?: string;
  username: string;
  is_admin: boolean;
  csrf_token: string;
  theme: Theme;
  app_name: string;
  app_version: string;
  allowed_roles: string[];
  role_permissions?: Record<string, RolePermission>;
  /** User's chosen default role. Computed: explicit choice if still in
   *  allowed_roles, else first of allowed_roles, else null. Set via
   *  PUT /api/me/default-role. */
  default_role: string | null;
  /** True when admin created or reset the user's password and required them
   *  to change it on next login. Cleared by PUT /api/me/password on success.
   *  Frontend RequireFreshPassword guard redirects to /change-password while
   *  this is true. */
  must_change_password: boolean;
  /** The configured password policy. Read here, not from /api/config, because a
   *  session that must change its password may only read /api/me. */
  password_policy?: PasswordPolicy;
  /**
   * True when admin set `disable_deletion: true` in config.json OR the
   * `DISABLE_DELETION` env var is set. UI uses this to disable delete controls
   * before the user clicks (avoids the "click → 403" UX dead-end).
   */
  disable_deletion: boolean;
  /**
   * Server-enforced per-file upload limit in bytes. Surfaced to the client so
   * uploads that would fail server-side can be rejected pre-flight with a
   * useful "file X is N MB, limit is M MB" message — without this the user
   * just sees a generic 400 after the file has already streamed over the wire.
   */
  max_file_size: number;
  /** MCP state for this account (1.8.0): the kill switch, whether apps can connect
   *  through the instance's sign-in, and whether this account's personal tokens work. */
  mcp?: McpAccess;
  /** How this session signed in; "Confirm it's you" on the consent page repeats it. */
  session_amr?: "pwd" | "oidc";
}

export interface McpAccess {
  enabled: boolean;
  connect_apps: boolean;
  personal_tokens: boolean;
}

export interface AppInfo {
  auth?: {
    oidc_enabled: boolean;
    oidc_available: boolean;
    oidc_display_name: string;
    local_login: "all" | "admins" | "off";
  };
  // Whether session cookies carry the Secure flag (COOKIE_SECURE).
  cookie_secure?: boolean;
  app_name: string;
  app_description: string;
  app_version: string;
}

export interface LoginResponse {
  user: User;
}

export type BucketList = string[];

export interface FileEntry {
  name: string;
  is_directory: boolean;
  size: number;
  last_modified?: string; // ISO string, only for files
}

export interface FileListResponse {
  files: FileEntry[];
  path: string;
  total_count: number;
}

/**
 * Response from GET /api/buckets/.../files?client_load=1. The /v2 UI loads one
 * of these chunks (up to max_client_load objects) into memory and paginates
 * client-side. `truncated` is true when S3 has more objects than this chunk;
 * `next_token` resumes from where this chunk stopped.
 *
 *  - `directories` is populated ONLY on the first chunk (no `continuation_token`).
 *  - `next_token` is the opaque S3 continuation token for the next chunk, or
 *    `null` when the folder is fully drained.
 */
export interface ClientLoadPage {
  directories: FileEntry[];
  files: FileEntry[];
  truncated: boolean;
  next_token: string | null;
}

export interface Ban {
  username: string;
  banned_until: number; // unix epoch seconds
  banned_at: number;
  reason: string;
}

export interface AdminUser {
  managed_by_sso?: boolean;
  auth_source: "local" | "oidc";
  is_disabled: boolean;
  id: number;
  username: string;
  is_admin: boolean;
  allowed_roles: string[];
  role_permissions?: Record<string, RolePermission>;
  missing_roles: string[];
  /** SSO link state (1.7.0). Optional so an older server without it renders
   *  the drawer without the Sign-in section. */
  sso_link?: SsoLink;
  /** SSO account in sync mode whose mapping has not been applied yet. */
  sso_waiting_first_login?: boolean;
  // created_at: not currently rendered — backend returns it but frontend
  // doesn't display it. Add back with a "Created" column when wanted.
}

export type SsoLinkState =
  | "none"
  | "pending"
  | "pending_expired"
  | "pending_invalidated"
  | "pending_issuer_changed"
  | "linked"
  | "linked_issuer_changed"
  | "retained";

/** Admin projection of an account's SSO link. Only the fields that belong to
 *  the state are present. */
export interface SsoLink {
  state: SsoLinkState;
  email?: string;
  expires_at?: string;
  issuer_host?: string;
  subject?: string;
  last_login_at?: string | null;
}

export type SsoLinkAction = "merge" | "pending" | "cancel" | "remove" | "unlink";
export type SsoMappingMode = "sync" | "initial";

export interface SsoLinkPreview {
  user_id: number;
  username: string;
  is_admin: boolean;
  is_disabled: boolean;
  must_change_password: boolean;
  sso_link: SsoLink;
  mode: SsoMappingMode;
  sso_configured: boolean;
  email_linking: boolean;
  local_login: "all" | "admins" | "off";
  active_pats: number;
  actions: SsoLinkAction[];
  confirm: Partial<Record<"pending" | "cancel" | "remove" | "unlink", string>>;
  pending_unavailable_reason:
    | null
    | "EMAIL_LINKING_OFF"
    | "SSO_NOT_CONFIGURED"
    | "ADMIN_NEEDS_MERGE";
  unlink_unavailable_reason: null | "LOCAL_LOGIN_UNAVAILABLE";
}

export interface SsoLinkCandidate {
  id: number;
  username: string;
  created_at: string;
  subject: string;
  email: string | null;
  last_login_at: string | null;
  is_disabled: boolean;
  active_pats: number;
  roles: string[];
  is_admin: boolean;
  confirm: string;
}

export interface SsoLinkCandidatesResponse {
  mode: SsoMappingMode;
  truncated: boolean;
  candidates: SsoLinkCandidate[];
}

export type SsoLinkCreatePayload =
  | {
      mode: "merge";
      source_id: number;
      confirm: string;
      confirm_username?: string;
    }
  | { mode: "pending"; email: string; days: number; confirm: string };

export interface SsoLinkCreateResponse {
  user: AdminUser;
  removed: string | null;
  revoked_tokens: number;
}

export interface SsoLinkDeletePayload {
  confirm: string;
  password?: string;
}

export interface SsoLinkDeleteResponse {
  action: "cancel" | "remove" | "unlink";
  user: AdminUser;
  revoked_tokens: number;
}

export interface AdminUsersResponse {
  users: AdminUser[];
  available_roles: string[];
}

export interface CreateUserPayload {
  username: string;
  password: string;
  is_admin: boolean;
  allowed_roles: string[];
  role_permissions?: Record<string, RolePermission>;
  must_change_password?: boolean;
}

export interface UpdateUserPayload {
  is_disabled?: boolean;
  is_admin?: boolean;
  allowed_roles?: string[];
}

/** Per-role permissions from GET /api/me. `presign` is false for SSE-C roles
 *  (temporary links can't carry the customer key); absent on older servers. */
export interface RolePermission {
  delete: boolean;
  presign?: boolean;
}

/** Server-side encryption of a role (ASM-85). `null` turns it off on save. */
export type RoleEncryption = "SSE-S3" | "SSE-KMS" | "SSE-C";

export type BucketAccess = "all" | "selected" | "none";

export interface AppRole {
  allow_delete?: boolean;
  name: string;
  type: "default" | "profile" | "assume_role" | "credentials" | "s3_compatible";
  description?: string;
  // Type-specific fields (most are optional depending on type):
  profile_name?: string;
  role_arn?: string;
  access_key_id?: string;
  secret_access_key?: string;
  region?: string;
  endpoint_url?: string;
  use_ssl?: boolean;
  verify_ssl?: boolean;
  addressing_style?: "auto" | "virtual" | "path";
  // Missing or null: every bucket. An empty list: none with schema_version 2, every
  // bucket without it.
  allowed_buckets?: string[] | null;
  // Form-only (schema_version 2): which of the three the admin chose.
  bucket_access?: BucketAccess;
  // Server-side encryption, for every role type. GET /api/config never returns
  // sse_kms_key_id; a blank value on save keeps the stored one.
  sse_type?: RoleEncryption | null;
  sse_kms_key_id?: string;
  // Name of the environment variable holding the SSE-C key (never the key).
  sse_customer_key_env?: string;
  // Response-only (GET /api/config): a KMS key ID is stored for this role.
  // toWritableConfig drops it from saves.
  sse_kms_key_id_set?: boolean;
  // Write-only: drop the stored KMS key ID (use the bucket's default key).
  sse_kms_key_id_clear?: boolean;
  // Response-only (GET /api/config): an SSE-C role whose key variable is set in the
  // environment. Its connection fields are operator-managed (edit config.json).
  sse_key_from_env?: boolean;
  // Response-only (GET /api/config): the role is set by environment variables,
  // read-only in the UI and left out of save payloads.
  managed_by_env?: boolean;
  // Response-only, with schema_version 2. unavailable_reason and sse_approved are for
  // administrators; a role that can't be used is sent back unchanged in saves.
  available?: boolean;
  unavailable_code?: string;
  unavailable_reason?: string;
  sse_approved?: boolean;
}

// Response-only, administrators only: where the settings live and their state.
export interface ConfigurationState {
  mode: "database" | "managed";
  endpoint_policy: "strict" | "compatible";
  key_state: "not-needed" | "available" | "missing" | "mismatch";
  warnings: string[];
}

export interface PasswordPolicy {
  password_min_length: number;
  password_min_uppercase: number;
  password_min_lowercase: number;
  password_min_digits: number;
  password_min_special: number;
}

export interface AppConfig {
  // 2 when the configuration has versions; absent for config.json.
  schema_version?: number;
  // Response-only: the version a save names in If-Match. null in managed mode.
  generation?: string | null;
  configuration?: ConfigurationState;
  auth?: Record<string, unknown>;
  mcp_oauth?: unknown;
  auth_runtime?: {
    issuer: string;
    client_id: string;
    oidc_enabled: boolean;
    oidc_available: boolean;
    effective_local_login: string;
    mapping_mode: string;
  };
  roles: AppRole[];
  default_role?: string;
  enable_lazy_loading: boolean;
  max_file_size: number;
  // Cap on objects the /v2 UI loads into memory before showing "Load more".
  max_client_load: number;
  // Presigned URL lifetime settings (seconds). default_ttl is granted when no
  // explicit expires_in is requested; max_ttl bounds per-link overrides.
  presigned_url_default_ttl: number;
  presigned_url_max_ttl: number;
  disable_deletion: boolean;
  // Which text files preview inline in the UI (media/pdf always preview).
  preview_text_extensions?: string[];
  // Which uploads get Content-Disposition: inline (open in browser via CDN).
  upload_inline_extensions?: string[];
  data_dir?: string;
  is_read_only?: boolean;
  current_role?: string;
  password_min_length: number;
  password_min_uppercase: number;
  password_min_lowercase: number;
  password_min_digits: number;
  password_min_special: number;
  // MCP server settings
  mcp_enabled: boolean;
  mcp_disable_writes: boolean;
  mcp_text_extensions: string[];
  mcp_global_max_read_bytes: number;
  mcp_summary_max_keys: number;
  mcp_summary_prefix_scan_pages: number;
  mcp_list_page_size: number;
  mcp_list_max_page_size: number;
}

export interface ChangeMyPasswordPayload {
  current_password: string;
  new_password: string;
}

export interface ApiToken {
  id: number;
  name: string;
  is_read_only: boolean;
  max_read_bytes: number;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface ApiTokenWithOwner extends ApiToken {
  owner_username: string;
}

export interface ApiTokenWithPlaintext extends ApiToken {
  token_plaintext: string;
}

export interface CreateTokenPayload {
  name: string;
  is_read_only: boolean;
  max_read_bytes: number;
}

export interface AdminCreateTokenPayload extends CreateTokenPayload {
  user_id: number;
  /** The picked owner's username; the server refuses issuance if the id now belongs to someone else. */
  username?: string;
}

export interface MyTokensResponse {
  tokens: ApiToken[];
  used: number;
  limit: number;
}

export interface AdminTokensResponse {
  tokens: ApiTokenWithOwner[];
}

// Phase 6a-1: PUT /api/me/tokens/{id} and PUT /api/admin/tokens/{id} bodies.
// All fields optional; backend rejects empty bodies with 400.
export interface UpdateTokenPayload {
  name?: string;
  is_read_only?: boolean;
  max_read_bytes?: number;
}

// Admin uses the same shape as self-serve. Aliased for call-site clarity.
export type AdminUpdateTokenPayload = UpdateTokenPayload;

// --- MCP apps connected through the instance's sign-in (OAuth, 1.8.0) ---

export type OAuthClientKind = "known" | "configured" | "unknown";

/** Why an account may not connect an app (GET /api/oauth/request `refusal`,
 *  POST /api/oauth/decision `detail.reason`). */
export type OAuthRefusal =
  | "PASSWORD_SIGN_IN_NOT_ALLOWED"
  | "ADMIN_NOT_ALLOWED"
  | "CLIENT_NOT_ALLOWED"
  | "GRANT_LIMIT"
  | "NOT_ALLOWED";

/** GET /api/oauth/request: what the consent page shows. */
export interface OAuthRequestInfo {
  /** Untrusted text from the app's description, already length-capped and cleaned. */
  client_name: string;
  client_kind: OAuthClientKind;
  /** The full app address, only for an `unknown` app. */
  client_id: string | null;
  client_host: string;
  /** Where access goes after approval: a host name, `loopback` (this computer) or a private scheme (`cursor://`). */
  redirect_host: string;
  account: { username: string; roles: number; is_admin: boolean };
  /** The hard lifetime of a connection in days; activity never extends it. */
  access_days: number;
  needs_recent_sign_in: boolean;
  allowed: boolean;
  refusal: OAuthRefusal | null;
}

export interface OAuthDecisionPayload {
  approve: boolean;
  allow_write: boolean;
}

export interface OAuthDecisionResponse {
  /** The app's own validated return address; opened with location.assign. */
  redirect: string;
}

/** One row of GET /api/me/connected-apps (usable ones first, then newest connected). */
export interface ConnectedApp {
  id: number;
  client_name: string;
  client_kind: OAuthClientKind;
  client_host: string;
  redirect_host: string;
  access: "read_only" | "read_write";
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
  revoked_at: string | null;
  revoked_reason: string | null;
  /** The effective state from the server's validity check (never revoking). */
  status: "active" | "paused" | "expired" | "ended";
  /** Why an ended or paused app does not work: a stored revocation or a refused condition. */
  ended_reason: string | null;
}

export interface ConnectedAppsResponse {
  apps: ConnectedApp[];
}
