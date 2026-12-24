# Project instructions

This file is the canonical project guide shared by Claude Code and Codex.
When this repository is checked out inside the workspace, a session started
directly here must, before planning or editing, read the [workspace root
guide](../../AGENTS.md) and every applicable document in the [neutral contract
directory](../../.harness/contracts/engineering/) completely. Those shared
project obligations remain applicable, but the full workspace harness (MCP,
hooks, roles, and skills) is guaranteed only for sessions started from the
workspace root. In a standalone clone where that parent workspace is absent,
this guide remains self-contained and workspace extras are unavailable. Start
from the workspace root when shared tooling is required.

# Another S3 Manager

## OIDC login (1.3.2)

- Access owns OIDC settings, networking, strict ID-token validation, transactions,
  identity provisioning and literal claim mapping. Web/MCP/CLI/Storage use only
  the Access package root. No migration is added by this feature; PR 2 supplies
  identities, the transaction ledger and applied-mode storage.
- Enable only with `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `PUBLIC_URL` (canonical origin, plus
  the base path when one is set; startup refuses a mismatch with SSO on).
  `OIDC_CLIENT_SECRET_FILE` wins over `OIDC_CLIENT_SECRET`; unreadable files fail.
  No secret enters config, export or logs. HTTPS requires Secure cookies.
  `OIDC_ALLOW_INSECURE_HTTP=true` is development-only and does not permit private IPs.
- `OIDC_ALLOWED_PRIVATE_ORIGINS` grants exact scheme/host/effective-port origins.
  All DNS answers and the pinned connected peer are checked before request bytes;
  verified TLS/SNI, no redirects/proxy environment, 5s timeout and 1 MiB streamed
  cap apply to initial discovery, refresh, JWKS and token exchange.
- A password reset (admin route, own account included, or console) revokes the
  account's personal tokens in the writer transaction; `change_own_password` keeps
  them. A start that applies a new `ADMIN_PASSWORD` is a reset too. Every reset is
  `users.reset_password` (password and `tokens.revoke_active_tokens` together).
- `LOCAL_LOGIN` overrides `auth.local_login` (`all`, `admins`, `off`; default all).
  Discovery outages never change that policy. Off without OIDC is a startup error.
  Stored `auth.oidc` supports display_name, scopes, username_claim, groups_claim,
  session_max_minutes, email_linking and role_mapping (`mode`, `require_match`, `rules`).
  Lifetime is integer 1–10080, effective default 180; null inherits validated
  JWT_ACCESS_TOKEN_EXPIRE_MINUTES. require_match=false and authz_max_days are rejected.
- Sync and initial both check eligibility on each login; only accepted SSO login
  changes mapping_mode_applied. Applied-sync sessions/PATs/download/destructive
  retries deny at the stored deadline (exactly seven days); NULL fails closed.
  Initial denial preserves manual grants, bumps epoch and does not renew freshness.
  Disabled callbacks and callbacks after console local recovery mutate nothing.
- All config publishers and callback commits use lock order role_grants_lock →
  config lock → database writer lock. No external API or password hashing work under publication locks.
  Every Access write decided on the configuration opens `users.write_scope(config)` with that
  snapshot and runs inside `access.retry_on_configuration_change` (three
  attempts, then `ConfigurationChanged`: 503 / MCP `CONFIG_UNAVAILABLE`, nothing written). The scope
  compares a managed file with the snapshot before its transaction starts and holds the config lock
  through the commit; the stored generation is compared inside the transaction.
  Token exchange, code redemption and hashing stay outside the repeated part.
  An invalid managed file is never applied, and every operation that reads config,
  including sign-in, is refused until it is fixed. Every web route and every `/mcp`
  request answers 503 with the reason; an MCP tool that reads it fails with
  `CONFIG_INVALID` and the same reason. The 503 detail is
  `{code, message}`; `ConfigUnavailable` (stored configuration) is a `ConfigInvalid` with a fixed text.
  `ConfigInvalid` is not a `ValueError`, and
  adapter catch-alls call `config.reraise_config_invalid` first. Returned snapshots
  cannot mutate the shared cache. A configuration or account read is a database query, so it never
  runs on the event loop: a route that awaits nothing is a plain `def`, every other `async def`
  (middleware, body guard, MCP tool) offloads the read. `/health` reads nothing and stays on the
  loop. `tests/test_event_loop_offload.py` asks every route. Partial nested saves preserve security
  settings; runtime auth fields never belong in save payloads.
- Console recovery grammar: legacy `[PASSWORD] [--yes]` resets/recreates built-in
  local admin; an OIDC admin requires explicit `--local`. `--enable USER [--yes]`
  only clears disabled, accepts no password and never renews freshness/epoch.
  `--local USER [PASSWORD] [--yes]` atomically writes a usable policy-validated
  local password/source/provenance, clears applied mode/deadline and increments
  epoch, preserving disabled and grants. Both target flags together or repeated
  target flags are usage errors. Named targets must exist; no implicit creation.
  Missing confirmation/password in non-TTY exits 2; missing target, abort, mismatch
  or failed validation exits 1. Unreadable recovery config uses minimum 8, one
  uppercase/lowercase/digit, zero required special characters. Enable is separate.
- Browser cookie jars have one active account; last callback Set-Cookie wins.
  session_identity is opaque, never a JWT; cross-tab signals contain no identity
  or credential. Account actions wait for authoritative me/CSRF after invalidation.
- Cookies have one home in `auth.py`: with `COOKIE_SECURE` true they are
  `__Host-access_token` and `__Host-oidc_tx_*` (Secure, Path=/, no Domain); a plain
  `access_token` is not a session. `COOKIE_SECURE=false` keeps the old names and
  logs a startup warning. Under a base path every name gets `-<12 hex of sha256(base)>`
  (`auth.cookie_name`), still `Path=/`; the plain-mode transaction path becomes
  `<base>/api/auth/oidc/`. Without a base the names are unchanged. The client secret is read at code exchange (live
  rotation; only SSO fails if unreadable) and checked once at startup. Plain
  `http://` IdP origins must be in `OIDC_ALLOWED_PRIVATE_ORIGINS`. Rule claims are
  a fail-closed allowlist with one home in `access/oidc/mapping.py`
  (`rule_claim_allowed`, used by settings validation and again by
  `evaluate_mapping`): `sub`, `email`, `hd`, `groups`, `roles`,
  `realm_access.roles`, `resource_access.<client>.roles` and the exact
  `groups_claim`; `groups_claim` cannot be rooted in a user-editable standard
  claim or `upn`/`unique_name`. Errors name `rules[i]` (zero-based) and the
  claim, never the value. `email`/`hd` rules need `email_verified: true`;
  `username_claim` is not an access rule. File reload
  is authoritative (no omission merge). A start writes nothing server-side (the signed
  transaction cookie carries state, nonce, PKCE verifier and expiry); the ledger records
  a state hash only when a callback consumes it, with no global cap (C-03).
- Logout clears ASM's cookie only: it neither ends the IdP session nor revokes a
  copied cookie. Disable prevents JIT recreation; Delete does not. No automatic
  or self-service linking, UserInfo, RP logout, MCP OAuth or background IdP sync.
- Admin SSO linking (1.7.0, ASM-91). `access/oidc/links.py` is the only home of
  the pending format and its projections (every `user_identities` reader goes
  through them), `normalize_email` (strip, ASCII only, one `@`, dotted domain,
  ≤254, lowercase; J1 stores it in `email_at_link` for new verified JIT
  identities, else NULL), state computation, consumption, "become SSO" and the
  confirm token: `v1.` + base64url HMAC-SHA256, key HKDF(JWT secret,
  "asm-sso-link-confirm-v1"), canonical sorted-key JSON over action, mode,
  issuer, target/source state, identity and sorted active PAT ids, compared
  with `compare_digest`; a mismatch is 409 `LINK_STATE_CHANGED`. No Alembic
  revision: a pending link is a `user_identities` row with subject
  `"§pending:" + sha256(issuer + "\n" + email) + ":" + session_epoch` (U+00A7 is
  non-ASCII, so no 1.6+ IdP `sub` can match; `commit_login` refuses the marker
  before any lookup), `email_at_link` = email and `last_login_at` reused as the
  expiry. It is valid only while the account's `session_epoch` equals the stored
  epoch, so password change/reset, console `--local` and Disable void it; there
  are no cancel hooks in other writers. At most one identity row per account, of
  any issuer, pending included; cancel/unlink act by row id. States: `none`,
  `pending`, `pending_expired`, `pending_invalidated`, `pending_issuer_changed`,
  `linked`, `linked_issuer_changed`, `retained`. Routes
  `/api/admin/users/by-id/{id}/sso-link[/candidates]` read raw JSON (no Pydantic
  echo) and answer `{"detail": {"code", "message"}}` with codes
  `INVALID_JSON`, `INVALID_LINK_MODE`, `LINK_SAME_ACCOUNT`,
  `CONFIRM_USERNAME_MISMATCH`, `PASSWORD_REQUIRED` (400); `NOT_LOCAL`,
  `ALREADY_LINKED`, `LINK_TARGET_DISABLED`, `SOURCE_IS_SELF`, `SOURCE_NOT_SSO`,
  `SOURCE_DISABLED`, `LAST_LOCAL_ADMIN`, `LINK_STATE_CHANGED`,
  `EMAIL_LINKING_OFF`, `SSO_NOT_CONFIGURED`, `ADMIN_NEEDS_MERGE`,
  `LINK_EMAIL_PENDING`, `LINK_EMAIL_IN_USE`, `NOT_LINKED`,
  `LOCAL_LOGIN_UNAVAILABLE` (409); `INVALID_LINK_DAYS`, `INVALID_LINK_EMAIL`
  (422). Pre-linking needs `auth.oidc.email_linking: true`, which only the
  operator changes (web saves keep it and refuse a change, as for every key of
  `auth`: the whole SSO policy, `local_login` included); admins link by merge
  only. `users.count_enabled_local_admins` and `users.become_local` are shared
  with console recovery. Mapping rules accept boolean `admit`;
  `access.rule_has_effect` (admin, roles or admit) is the one "rule has an
  effect" check for settings validation and config pruning. S1: PAT
  create/update/revoke re-check the actor (identity, epoch, enabled,
  must_change_password, admin) in the writer transaction.
- Reverse proxies must redact code/state/token/id_token_hint/client_secret/
  code_verifier/refresh_token and cookies. Application redaction does not sanitize
  browser traces. OIDC browser CI is remote-only with distinct sites, no traces,
  videos/screenshots/HTML reports/raw logs uploaded, including failure/retry.
  Full suites/builds and image-size measurement remain remote CI obligations.

## MCP OAuth (1.8.0, ASM-18)

- Access owns it in `access/oauth/`: `settings` (the validated `mcp_oauth` view),
  `clients`/`cimd`/`redirects` (client kinds, CIMD fetch, exact redirect matching),
  `pending` (authorize requests and codes, in memory only, lost on restart),
  `grants` (the `oauth_grants` table and the one validity check `grants.check`,
  run on every use, refresh, redemption and decision), `tokens`, `limits` and `flow`.
  Routes in `main.py` and `/mcp` are thin adapters over the Access root.
- `mcp_oauth` keys: `enabled`, `clients_allowed` (`known`/`any`/`configured`),
  `trusted_client_hosts`, `clients[]` (`adm_…`), `grant_days` (1–30, 7, a hard
  limit from approval), `access_token_minutes`, `recent_sign_in_minutes`,
  `allow_admin_accounts`, `personal_tokens`. Operator-only; `MCP_OAUTH_ENABLED`
  overrides `enabled`. Enabled needs `PUBLIC_URL`: https, plain http only on
  `localhost`/`127.0.0.1`/`[::1]`; every emitted URL comes from it.
- Off (or `mcp_enabled=false`) keeps grants: `/mcp` refuses them, refresh answers
  `invalid_grant`, OAuth paths 404, Connected apps shows `paused` with Disconnect.
- CI: `scripts/ci/run-oidc-e2e.sh` runs a second phase on `http://127.0.0.1:8080`
  (the loopback exception) with the `oidc-oauth` Playwright project: authorize →
  SSO → consent → PKCE token → `list_roles` → `READ_ONLY_GRANT` → Disconnect → 401.

Lightweight web UI for managing files in S3 and S3-compatible storage.

> **This is a public repository.** Never commit, push, or include in PR descriptions / commit messages / issue bodies any absolute paths from a developer's local filesystem (e.g. `D:\...`, `/Users/...`, `C:\...`, `/home/...`). Specs and plans for this project live out-of-repo per the shared workspace specs-and-plans contract — when referencing them in a PR description, use only the **relative tail** (e.g. `specs/2026-05-02-foo-design.md (out-of-repo)`), never the full absolute path. Personal directory structure leaking into a public repo is a privacy issue and looks unprofessional.

## Stack

- **Backend**: Python 3.13+, FastAPI, Boto3, JWT auth (cookie-based), per-username ban for brute-force defense
- **Frontend**: React + Mantine (Vite); FastAPI serves the built SPA at `/`
- **Deployment**: Docker, Docker Compose, Kubernetes (chart hosted at [github.com/kruchenburger/helm](https://github.com/kruchenburger/helm) — in progress)
- **Package manager**: uv

## Structure

```
another-s3-manager/
├── src/
│   └── another_s3_manager/
│       ├── __init__.py
│       ├── access/          # Access context: authentication, repositories and access policies
│       ├── storage/          # Storage context: path/prefix, upload/TTL/limit, listing-pagination rules (pure)
│       ├── accounts/         # Accounts context: s3manager env → roles, role-setting validation (pure)
│       ├── configuration/    # Configuration context: document formats and rules, key and protected values, the managed file, the stored configuration, startup import, console
│       ├── main.py          # FastAPI app, API endpoints
│       ├── auth.py           # Web auth dependencies and compatibility exports
│       ├── config.py         # Configuration facade: the authority in use, env roles, setting resolvers
│       ├── constants.py      # App constants, paths
│       ├── database.py       # SQLAlchemy engine + session_scope()
│       ├── models.py         # ORM models (User, Role, Ban)
│       ├── control_record.py # Format of the app_config control row (pure)
│       ├── s3_client.py      # S3 client, role management
│       ├── secret_files.py   # Exclusive, durable creation of generated secret files (JWT and configuration key)
│       ├── storage_service.py # Storage application service: the adapters' only S3 boundary
│       ├── errors.py         # Typed S3 errors and the one boto error classifier
│       ├── users.py          # Import-only compatibility shim for access/users.py
│       ├── utils.py          # Bucket/role name validation, base-path syntax, boto error and header formatting
│       ├── web_base.py       # Sub-path hosting: BasePathMiddleware, <base> injection (web adapter)
│       └── static/app/       # React SPA build output (generated, not tracked)
├── migrations/               # Alembic migrations (env.py + versions/)
├── alembic.ini
├── tests/                    # pytest tests
├── frontend/                 # React + Mantine source
├── data/                     # Runtime data (not tracked)
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
└── uv.lock
```

## Contexts

The code moves to bounded contexts one release at a time. Rule: every access policy has
exactly one home, and the web routes, MCP tools, move jobs and CLI are thin adapters that
call it and translate its error.

- `access/` — authentication and access policies. `principal.py` owns raw-grant
  principals and account identity normalization; `passwords.py` owns hashing and
  fallback; `sessions.py` owns HS256 JWT and CSRF generation; `users.py` and
  `tokens.py` own persistence and the single role-grants lock. Top-level `users.py`
  and `api_tokens.py` are import-only compatibility shims. Session, local-password
  and bearer authentication use the public service facade; web/MCP adapters keep
  their existing error mapping and dictionary projections. Authorization includes role grants, admin role expansion, bucket allow-lists, the MCP write gate and
  the deletion gate (instance-wide and per role: `deletion_allowed` / `require_delete`), composed by `require_destructive` (role grant, bucket allow-list, then deletion gate). `policies.py` holds pure rules over a passed-in config, `service.py`
  raises `AccessDenied(code, message)` (a `PermissionError` subclass), `__init__.py` is the
  public API. Adapters map `AccessDenied.code` to their own answer in one table each.
  A bucket list means one thing in `policies.py`: missing or `null` is every bucket, a list is its members, `[]` is
  none (`allows_no_bucket`). Only a file without `schema_version` has the 1.x meaning: reading it turns its `[]` into `null`.
  `list_buckets_for_role` answers `[]` for a No buckets role without calling S3. Only a role that
  `allows_every_bucket` may ask S3 for all names; `Attempt.check` repeats that (`every_bucket`) before each request.
- `storage/` — path and prefix rules (`paths.py`: object key, folder prefix, delete
  target, search prefix, exact move/folder keys) and limit checks (`limits.py`: upload
  size, presigned TTL grant and its 60 s floor). Pure: imports no config, Access, S3
  client or framework; callers pass resolved values. `InvalidPath` is a `ValueError`
  whose text is the web route's message. Web routes and MCP tools both use
  `mode="strict"`: whitespace and trailing `/` stripped; a leading `/`, a `..` path
  segment (not `..` inside a name), control characters and keys over 1024 UTF-8 bytes
  refused. MCP object tools pass `allow_folder_key=False` (a trailing `/` is refused with
  `FOLDER_KEY`, not stripped); `delete_target` treats only a raw last-character `/` as a
  folder. MCP maps `InvalidPath` in one table (`INVALID_PATH`, `KEY_TOO_LONG`,
  `ROOT_PATH`; unknown codes fall back to `INVALID_PATH`). Move/folder routes keep the exact byte-preserving rules; a `..` segment in
  a new name, folder path or move destination is `NAME_DOT_DOT` (`..` inside a name is
  allowed). The `..` segment rule has one home (`paths.py`) and one SPA mirror
  (`hasDotDotSegment` in `folderOperations.ts`). MCP `presigned_url`
  uses `resolve_presigned_ttls` like web but clamps instead of rejecting; the default is
  clamped into `[60, max]` by `storage.clamp_presigned_ttl` (also shown by `/api/config`).
  Server-side encryption (ASM-85) has one home, `storage/encryption.py`: the role's
  `Encryption` value and its validation (`check_encryption_fields`: HTTPS and certificate
  checks for SSE-C; `encryption_from_role` adds the key), the request parameters per S3
  operation (`sse_request_params`), the presign rule (`require_role_presign_allowed`, SSE-C
  refused, by mode only) and KMS key ID redaction (`redact_kms_key_ids`).
  `config.resolve_role_encryption` is the only environment read: an env role reads
  `SSE_KEY`, a file role only `ASM_SSE_KEY_<ROLE>` (`storage.sse_key_env_for` and `check_key_variable`; names without
  A-Z/0-9 and two SSE-C roles on one variable are refused). A stored SSE-C role gets its key only after
  the operator approved its exact connection (`asm config approve-sse`; the import approves what 1.x already
  used), and the web may then change only its description, buckets and `allow_delete` (`CONFIG_OPERATOR_ONLY`).
  A managed file is the operator's own, so its roles need no approval. Connection flags compare as the
  client reads them (`storage.parse_client_bool`). Startup logs one INFO line per SSE-C role
  with its type, key variable and endpoint host: before setting `ASM_SSE_KEY_<ROLE>`, check
  that role's endpoint. A missing key never stops the instance: save,
  reload and startup accept it (startup logs one WARNING per role, `config.missing_sse_keys`)
  and that role alone refuses its S3 requests. In a stored configuration a key of the wrong length costs only
  its role too. In a managed file unsafe or malformed setups (HTTP, certificate
  checks off, wrong key length, collisions, invalid values) stop startup
  (`configuration.check_managed_roles`, CRITICAL + exit 1, before the schema changes). `config.require_role_presign_allowed` is the one presign entry point
  (web `/api/me`, the presign route, MCP). `s3_client` applies the parameters with one
  botocore `provide-client-params` handler per client and scrubs KMS key IDs from error
  responses in an `after-call` handler; `verify=None` when checks are on, so `AWS_CA_BUNDLE`
  is honoured. Web routes and MCP tools carry no SSE code.
  `config` → `storage` and `configuration.document` → `storage` / `accounts` and `configuration.legacy_settings` → `storage` are allowed imports
  (ignored edges in `access-no-adapters`). Limit values are resolved only by
  `config.py` (`resolve_max_file_size`, `resolve_presigned_ttls`,
  `resolve_max_client_load`, `resolve_global_read_cap`, `resolve_move_max_objects`).
  The MCP read cap is `access.effective_read_cap`; `read_file` checks it on the HEAD size and
  again on the read itself (`read_object_for_role(max_bytes=...)` sends a `Range` and reads at
  most `max_bytes + 1` bytes, so a replaced or range-ignoring object cannot exceed it).
  Settings validators sit with their rules: `storage/limits.py` (lazy loading, max file size,
  move/client-load limits, TTL pair, MCP limits; raises `InvalidLimitSetting`) and
  `access/passwords.py` (`validate_policy_settings`); the web route only maps the error.
- `storage/pagination.py` is the one listing-pagination rule: each ListObjectsV2 request asks
  only for the remaining budget (`remaining_page_size`) and `page_continuation` returns S3's
  own continuation token, so chunked listings (MCP recursive `list_files`, client-load) skip
  no key and report `is_truncated` only when S3 does. `storage/uploads.py`
  (`upload_content_disposition`) is the one `upload_inline_extensions` rule; web uploads and
  MCP `upload_file` both use it.
- `storage_service.py` is the Storage application service: web routes, MCP tools and the
  console CLI never import `s3_client` (import-linter `adapters-use-storage-service`); they call
  the `*_for_role` operations in its `__all__`, each a thin synchronous facade over the
  `s3_client` function of the same name (adapters keep their own threadpool offload). It is
  also the one place raw SDK errors are classified: a botocore `ClientError`, `BotoCoreError`
  or response-parser error becomes a typed `S3OperationError` through
  `errors.classify_boto_error`; other exceptions pass through. An error without a parsed S3
  error response gets a fixed message, never `str(error)`, because a parser error embeds the
  raw body of whatever the role's `endpoint_url` returned; KMS key IDs are redacted. Both
  adapters therefore answer one failure alike (a missing bucket is `S3_NOT_FOUND` in MCP too).
  Moves still reach S3 through `move_jobs`.
  An MCP write tool runs inside `storage_service.write_rule`: `check_attempt` asks Access again whether MCP
  may write before every request that isn't a Get, Head or List.
- Every S3 request is admitted (`s3_client.Attempt`). `admit` authorizes a `*_for_role` operation and
  pins the role's connection (storage target and signing secret; the secret is only compared in memory); `run_admitted` (moves and folders: `admitted` with `s3_unit`) makes it
  active for the block. A `before-sign.s3` handler on every client runs `Attempt.check` before each
  signed HTTP attempt (pages, parts, SDK and credential retries, aborts, probes, presign): account by id
  and generation, role, buckets, role availability, target, all against `config.current_config()`,
  never the operation's pinned snapshot. A different connection is `ROLE_CHANGED`,
  and so is a bucket listing whose role no longer allows every bucket.
  An adapter that calls several operations for one request wraps them in `storage_service.one_action()`
  (`read_file`); a nested one joins the outer. `move_object_for_role` is one action; a move job pins the
  target for the whole job and the secret per unit. Requests of a destructive
  guard keep their stricter check (deletion gate too) instead. A new S3 operation needs `admit` and
  `run_admitted`, and its worker threads must run in the caller's context (`_ContextExecutor`).
  `REFUSALS` are final: never retried, never classified as S3 errors. A refused
  `AbortMultipartUpload` adds a note about the parts left behind. Clients are cached per role under
  (authority, target), built and probed under a per-key lock only, and stored only if no clients were
  dropped meanwhile and their configuration is still in use.
- `configuration/` — the one home of the configuration. Its authority is recorded once, in the control row of
  `app_config`: `database` (the document row; the web and `asm config` change it) or `managed` (the operator's
  file, followed while ASM runs and never written). Nothing falls back from one to the other.
  `bootstrap.py` decides at startup: `choose_mode` is the whole state table over `ASM_CONFIG_MODE`, the
  recorded mode and the state of the file. `check` runs before the schema changes, against the control record
  that is there or that the upgrade will write (`schema.startup_control`): it reads the file, the key source and the
  roles of a managed file, and creates a key the import will need, so that what it refuses leaves 1.8 startable. It is
  the `preflight` of `schema.ensure_schema`, on a server under the migration lock that the upgrade holds too: a
  catalog another process is still creating is never judged, and the schema never changes without the check.
  A refusal goes through `main._refuse_start`, which names the way back to 1.8 as the database is now: the
  downgrade, with `prepare-rollback` first once a configuration is adopted, and nothing once the first start has completed (the
  imported file retired and the accounts adopted) or on an installation that began with 2.0.
  `activate` records the first authority and imports a 1.x file in one transaction;
  `retire_source` renames the file after the accounts are adopted too (a read-only one is recorded as `kept` and
  never touched). The file inside the package is only the source of a first adoption, which the control record
  remembers (`package-file`); `config.follow_source` then switches to the configured path, except for a managed
  installation that has no other file; `activate` forgets the package file once a usable one is configured.
  Every step may run again after an interruption, and an initialized configuration is never imported over.
  An import keeps every grant. The settings of a schema-2 file pass the checks of a web save
  (`document.normalize_file_settings`), in managed mode too, and a wrong one refuses the file by name. Those of a
  1.x file keep the value 1.8.0 worked with, also outside today's range (`legacy_settings.carry_over`, with a log line
  for each that differs from the text); a save accepts such a stored value while it is unchanged. An incomplete
  role doesn't refuse an import, as in 1.x: it is imported as unavailable and logged.
  `source_file.py` reads and classifies the file (missing, unreadable, read-only, writable are four different
  states) and retires exactly the imported content to `*.migrated.bak`, 0600, never over an older backup.
  `document.py` holds the pure rules over a document: what a save may omit (`merge_update`, stored secrets and
  role security fields), what it may not change, the overlay and strip of environment roles, and
  `prepare_update` against an old document. `service.py` holds `load_managed` (a file that can't be used
  withdraws the settings until it is corrected), `DatabaseConfiguration` and `Console`.
  `config.py` is the facade every other module calls. It keeps which authority is followed, the managed file's
  cache and its lock, defaults and 1.x normalization, environment roles, and the limit, TTL, encryption,
  endpoint-policy and base-path resolvers. It passes itself to
  `configuration/` as the injected dependency: a name that `ConfigurationFile` or
  `UpdateEnvironment` lists takes effect there when replaced on `config`, other names do not; never import `config` from `configuration/`. `document.py`
  gets the Access rules the same way, because importing Access would reach the database.
- `load_config()` returns a `Snapshot`: a private dict that knows its authority (`managed` plus a
  process-local revision, or `database` plus the stored generation), its `hold()` (a managed file is compared
  again before the transaction) and its `recheck(session)`; `users.write_scope(config)` uses both.
  Pass it on as it is to the Access write that depends on it; a rebuilt plain dict confirms nothing.
  `config.operation()` is one operation boundary: an HTTP request (`_ConfigurationOperation`, outside
  every other middleware but the base path), an MCP tool call (`_tool_call`), a console recovery
  write. Inside it the stored configuration is read once and `force_reload=True` moves on to the
  current generation. Outside (move jobs) every load is current. `config.current_config()` is the
  read for a check before an S3 request: the whole file is compared with what was parsed, or the
  stored generation with the cached one, so an unchanged configuration is neither validated nor
  copied. It shares its content with the cache: never change what it returns. With
  `users.get_user_by_id` (one statement) it is the whole cost of a check;
  `tests/test_storage_attempts.py` counts the statements, loads and copies. A managed file is never
  pinned: an edit is visible on the next load, also inside an operation.
- `service.DatabaseConfiguration` reads, caches and
  publishes the rows of `app_config`; `publish` is the only writer of a change, `initialize` the only one of a first
  authority. Under role_grants_lock → config
  lock → writer: generation, actor, document, grant pruning, both rows, one commit. It derives added and
  removed role names itself and prunes their grants and SSO rule references; a preparation can't skip that.
  The snapshot and the S3 clients switch after the commit, one switch at a time and only to the stored
  generation. A failed switch or a commit error leaves no snapshot, so the next use reads the row. Unusable rows raise `ConfigUnavailable`, never a fallback. `document.py` owns the schema-2 formats:
  strict JSON (`parse_json`, the one reader; errors never quote input), the interchange form
  (`parse_interchange`, `dump_interchange`; no `schema_version` means 1.x, where an empty
  `allowed_buckets` becomes `null`), the stored form (`parse_stored`, `dump_stored`), what only the
  operator may change (`enforce_web_authority`), a web save over stored settings
  (`prepare_web_publication`: an unusable role sent back unchanged is carried byte for byte, a new or changed one must pass `role_settings_problem`) and why one stored role can't be used.
  `protection.py` owns the key source (`ASM_CONFIG_KEY_FILE`, `ASM_CONFIG_KEY`, then
  `DATA_DIR/config.key`; a set source is never skipped), the encrypted role secrets, the key check,
  the SSE-C approval and endpoint-exception tags, `rekey` and `recover`. Rules: an envelope is
  kept byte for byte unless its secret is replaced; one bad role never affects another;
  the key check goes with the last protected value; web saves treat `web_locked_roles` as approved; only `approve_sse_role` turns an unapproved role into an approved one; no key, secret or envelope
  reaches a repr, log or error. The stored formats are pinned by literal vectors in
  `tests/configuration/test_configuration_protection.py`: never regenerate them.
- `asm config` is a thin adapter: `cli.py` parses, asks and prints, `configuration.Console`
  (`config.console()`) holds every rule and returns names, never secrets. A change is a `Proposal`:
  it is computed once for the confirmation (with a throwaway key if one would be generated) and again
  inside `publish`, which refuses when the confirmed generation is gone. What a confirmation relied on (generation,
  managed file, key, rollback export, copy target) is checked again inside the transaction that deletes
  or replaces something, after `begin_write`. `switch-mode database` adopts names with the grants they
  have; only names the new file drops are pruned. Endpoints are printed through
  `document.shown_endpoint`, never raw. Codes are in `DocumentError`;
  an `OperatorRefusal` carries its whole console message. A file replaces the configuration as a whole,
  but a secret it omits, blanks or redacts is kept for the role of the same name; `set` takes only
  `settable_paths()`. `${NAME}` is allowed in the credential fields of a managed file only. Before
  the first start recorded an authority every change is refused. Output files are new, 0600 and
  fsynced.
- Boundaries are enforced by import-linter (`[tool.importlinter]` in `pyproject.toml`,
  `uv run lint-imports`, also in CI): adapters (`main`, `mcp_server`,
  `reset_admin_password`, `cli`) do not import each other, `access` imports no adapter, no
  storage module and no web/MCP framework, and code outside `access` imports only its
  package root (`from another_s3_manager import access`), never `access.service` /
  `access.policies` / `access.errors`. Likewise code outside `storage` imports only its
  package root (`from another_s3_manager import storage`); Storage imports no adapter,
  config, Access, S3 client or framework. Configuration follows the same package-root rule. Accounts follows the same two contracts
  (`accounts-package-pure`, `accounts-api-only`); Access never imports it directly (only
  through config's overlay). Only `cli` imports `database_copy` (`database-copy-cli-only`).
  Other contracts include `adapters-independent`, `access-no-adapters`,
  `access-api-only`, `storage-no-adapters`, `adapters-use-storage-service`, `storage-package-pure`,
  `storage-api-only`, `accounts-package-pure`, `accounts-api-only`, `configuration-api-only`,
  `configuration-no-adapters`, `configuration-no-s3-client` (client-cache clearing is injected),
  `configuration-document-pure` (no ORM, file access, Access or framework, directly or
  through another module) and `configuration-protection-isolated` (no adapter, ORM, S3 client,
  stateful module or framework; it may create the key file through `secret_files`).
- A save has one entry point, `config.publish_web_update(new, actor=, expected_generation=)`: `CONFIG_MANAGED`
  in managed mode, else `DatabaseConfiguration.publish_web`, which validates the POST with
  `document.prepare_web_publication` inside the publication. It raises `ConfigUpdateError(status, message)` or a
  `DocumentError` code; the web route only maps them. Role-name rules, `validate_role_definition` and
  `validate_allowed_buckets` live in `accounts/roles.py`, with `require_connection_fields` (what the S3 client
  can't be built without; the client calls it) and `role_definition_problem` (why a stored role can't be used). A role's `allowed_buckets` must be a
  list of bucket names or `null` (names trimmed and lowercased; duplicates and invalid names
  refused): 422 on save, `ConfigInvalid` (503) when a managed file holds a bad value.
- `accounts/` owns the s3manager environment parser (`s3manager_env.py`, ASM-62): the
  cloudlena/s3manager `S3_<n>_*` / unnumbered variables become role dicts plus startup
  warnings and refusals (exit 1, CRITICAL naming the variable). `SSE_TYPE`/`SSE_KEY` map onto
  the roles' encryption fields (not a refusal); `config.env_bootstrap` refuses invalid
  encryption (key length, HTTPS) before the server starts. Pure: imports no config,
  Access, Storage, S3 client or framework (only the stdlib-only name rules in `utils`).
  Active only when `S3_1_NAME`, `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY` or a true `USE_IAM`
  is set and `S3MANAGER_COMPAT` is not `off`. `config.py` overlays env roles on every
  read (listed first, so `roles[0]` is the first instance), strips them on every write,
  refuses edits to them (422) and excludes them from grant pruning
  (`role_name_changes`); a same-name file role is `ConfigInvalid` except the untouched
  `Default` placeholder, which yields. Env roles are read-only, never persisted (secrets
  stay in env and memory: not in the database, export, `GET /api/config` or logs), and
  `GET /api/config` marks them `managed_by_env`. In compat mode startup also refuses the
  built-in default admin password (`access.admin_password_is_default`).
- Role-grant pruning has one home, `access.prune_role_grants_in_transaction(session, names)`: it
  removes the grants and clears explicit defaults in the caller's write transaction, and the
  caller commits. `access.prune_role_grants` opens its own transaction, calls it and logs.
- Access also owns current-account validation, account lifecycle and atomic password/session-epoch
  mutations. `principal_for` is the shared status entry point; its private snapshot seam accepts only
  trusted transaction or freshly loaded per-attempt state. `account_identity` is the single
  `(id, auth_generation)` rule used by sessions, PAT authentication, Storage and move jobs.
  `access/oidc/` owns strict settings, bounded discovery/JWKS/token transport,
  PKCE transactions, literal mapping and atomic identity/JIT persistence.
- Test layout: each policy once at the service level in `tests/access/`, plus a thin
  mapping test per adapter. Storage rules once in `tests/storage/test_storage_*`, plus a
  thin adapter test (`tests/test_web_storage_adapters.py`, `tests/test_mcp_storage_adapters.py`).
  s3manager env rules once in `tests/accounts/test_accounts_s3manager_env_*`, publication in
  `tests/test_config_env_roles.py`, adapters in `tests/test_web_env_roles_adapters.py` and
  `tests/test_mcp_env_roles.py`; Configuration boundaries, formats, protection, publisher, snapshots, the managed file and the first start
  (`test_bootstrap.py`: every startup state and interruption) in
  `tests/configuration/`, whole server starts in `tests/test_startup_configuration.py`. Tests follow a managed
  file unless they ask for the `stored_settings` fixture or a `DatabaseStore`; the `asm config` commands in `tests/test_cli_config.py`; what a lost race with a publication does to each Access write in
  `tests/access/test_access_configuration_races.py` (both authorities, `stored_config.before_write`);
  changes during an S3 operation in `tests/test_storage_attempts.py` (scripted transport, no network);
  `tests/conftest.py` clears every s3manager variable.

## Database

- SQLite remains the default. PostgreSQL 15+ (UTF8) and MySQL 8.4+ (InnoDB,
  page size at least 16384) are opt-in. MariaDB is unsupported. Run one
  instance per database. The configuration key (`config.key`) and the generated JWT secret stay in DATA_DIR.
- Startup and `asm db migrate` share `schema.ensure_schema()`. By default it
  upgrades SQLite through Alembic (already at head: a check without the writer lock). Server startup
  uses a dedicated NullPool connection and a 60-second migration lock.
  It creates tables from the models only on a fresh database, checks the
  catalog and stamps the head (`database.SCHEMA_HEAD`, `c200a001`). A server
  database at a known revision from `database.SERVER_BASELINE` (`c131a001`)
  on is upgraded through Alembic under the same lock and connection, then
  catalog-checked (`Schema upgraded from <prev> to <head>`); with
  `ASM_DB_MIGRATE_ON_START=false` it is refused as not up to date. Partial
  schemas require operator intervention. Revisions before `c131a001` are
  SQLite-only; from `c180a001` on every revision must be portable (bounded
  model types, PostgreSQL `SET LOCAL` lock/statement timeouts) and is admitted
  on servers by the `server_upgrade` Alembic attribute that only `schema.py` sets. Keep bounded
  strings, double-precision ban times, microsecond timestamps, and one
  dialect-specific unique index on active token names. The SQLite parity
  test compares the models with the revision chain. PR CI checks rollback
  on the same volume to the newest published non-prerelease `vX.Y.Z`
  release (`scripts/ci/previous_release.py`, override `ROLLBACK_BASE`),
  seeded by `scripts/ci/rollback-fixture.py`, with a setting and a credential changed in the stored configuration
  (`scripts/ci/rollback-edit-config.py`, `asm config`) and the file that `asm config prepare-rollback` writes.
  `scripts/ci/upgrade-check.sh` starts this version on the data of 1.8.0 by changing only the image, on a read-only
  file and on an empty volume.
- Access returns stored grants in Unicode code-point order. With no valid
  explicit default the first available grant wins. Admins keep config order.
  New usernames and new file role names saved through the web API are limited
  to 255 characters. These names and new or renamed token names reject NUL.
  Existing SQLite names, including environment roles, remain valid.
  `access.stored_name_problem` owns database-specific compatibility checks
  for role names and the OIDC issuer at startup and for file roles on reload.

- SQLAlchemy 2.0 (sync) + Alembic for migrations
- Default SQLite path: `<DATA_DIR>/another_s3_manager.db`
- `database.begin_write()` runs BEGIN IMMEDIATE on SQLite. Server writers lock
  the single current `alembic_version` row with SELECT FOR UPDATE. The five-second
  limit applies to database lock waits only, excluding pool and application locks.
- Only `ASM_TEST_DATABASE_URL` enables server tests. Use an isolated, disposable
  `asm_test_` database. The `db_engine` job clears its data between tests and
  creates separate temporary databases for schema and lock checks.
  Mark pure and SQLite-specific cases in those files with `sqlite_only`.
- Tables: `users`, `user_roles` (junction), `bans` (FK → users with CASCADE), `api_tokens` (FK CASCADE → users; stores SHA-256 hash of plaintext token, `is_read_only`, `max_read_bytes`, `revoked_at`), `user_identities`, `oidc_login_transactions`, `oauth_grants` (1.8.0, FK CASCADE → users; MCP apps connected through OAuth, refresh tokens stored only as SHA-256 hashes; never copied by `asm db copy`), `app_config` (the control row id=0: mode, origin, imported source, downgrade mark; the document row id=1 in database mode only)
- Users additionally store `auth_source`, `is_disabled`, `auth_generation`, `session_epoch`, nullable `sso_authz_valid_until` and nullable `mapping_mode_applied` (`sync`/`initial`). Applied-sync freshness and login-applied mode transitions are enforced by Access.
- Generation storage stays nullable for N-1-shaped inserts. New users get a random generation; a legacy NULL is materialized atomically before a Principal is returned.
- Identity links have unique issuer/subject and user/issuer constraints with user-delete cascade. The login ledger stores only SHA-256 hashes of consumed states and timestamps. Under the writer lock, consumption rechecks expiry, purges at most 100 expired hashes, and accepts a state once by updating an unconsumed legacy row or inserting an absent hash. Starts write no row.
- Access uses `write_scope()` for dependent writes, including token creation, edits and revocation, grant pruning and the lazy admin seed (hash first, recheck emptiness under lock). `touch_last_used` remains a single conditional update. The login window lock covers only in-memory changes. `ban_user` checks the current account and admin exemption under the writer lock. It and `unban_user` remove expired rows. `load_bans` and `check_ban` only read active bans. Bulk `save_bans` is for compatibility callers.
- Migration `c200a001` follows `c180a001` and adds `app_config` with its control row (`control_record.py` owns the format: mode, upgrade origin, downgrade mark). The origin (`fresh`, `legacy-database`, `legacy-sqlite-files`) is classified by `schema.py` before migrating, passed as the Alembic attribute `app_config_origin`, committed before the revision row moves and never overwritten. Without the attribute the revision refuses a database with accounts or a leftover table and records `fresh` otherwise. A leftover `app_config` (MySQL commits each DDL) is reused only with the exact shape and no document, else refused and never dropped.
- Leaving `c200a001` is a protocol in `schema._leave_app_config`, each step its own commit: check the export and mark the control row with the target under the common writer lock, move revision by revision (`app_config` kept), check the catalog, drop `app_config` last. Every start, `asm db status` and `asm db migrate` refuse a marked table; rerunning the downgrade resumes it. A missing `oauth_grants` at `c180a001` is recoverable only with the mark `c131a001`; otherwise it is damage. A new downgrade target belongs in `control_record.DOWNGRADE_TARGETS`. With stored configuration (or managed mode) every run, a resumed one too, first needs `--config-file`: `Console.require_rollback_export` compares it as JSON with the 1.8 form of what the database holds, read through the downgrade's own connection.
- Migration `c180a001` follows `c131a001` and only adds `oauth_grants`; its downgrade drops that table and nothing else (`asm db downgrade --to c131a001`, required before starting 1.7.x on the same data).
- Migration `c131a001` follows `35173f08b83b`. Downgrade is test/dev-only and loses the new security fields, identities and ledger. Both 1.5.0 and 1.4.2 use `c131a001` on SQLite. Rolling back between these images needs no schema downgrade. After serving users on a server database, restoring old SQLite can restore revoked access. Keep ASM closed to users until access is reviewed.
- Module: `database.py` (engine + `session_scope()`), `models.py` (ORM)
- SQLite alone imports `users.json` / `bans.json` on first startup (legacy files renamed to `*.migrated.bak`). `migration.read_legacy_accounts` validates both files, `access.adopt_legacy_accounts` writes users, grants, defaults and bans in one transaction, the rename follows the commit. A failure stops startup, and no default admin is created while the import is pending (`LEGACY_ACCOUNTS_PENDING`). Server engines warn and leave the files untouched.
- WAL journal mode + `busy_timeout=5000` set on every connection (readers no longer block on writers — matters with the ~40 concurrent boto3 worker threads); escape hatch `SQLITE_JOURNAL_MODE=delete` for network-mounted `DATA_DIR`. Backing up the DB file requires either `sqlite3 .backup` / the online backup API, or stopping the app first — copying `another_s3_manager.db` alone while the app is running can produce a torn snapshot (the `-wal` file holds uncommitted-to-main-file pages). No such backup tooling exists in this repo yet.

## Migration commands

`asm db status` reads the schema and reports row counts at head. An empty
database or missing SQLite file reports `not initialised` with exit code 0.
With `ASM_DB_MIGRATE_ON_START=false`, startup requires a complete schema at
head on every engine. Stop ASM before running `asm db migrate`, which ignores
this variable. Exit codes are 0 for success, 1 for refusal or failure and
2 for usage errors. In a source checkout, prefix the commands with `uv run`.

```bash
asm --version
asm db status
asm db migrate
asm db downgrade --to <revision> [--config-file <file> [--if-generation N]] [--yes]
asm db copy [--from <sqlite path>] [--to <URL>] [--replace] [--yes]
```

Stop ASM before running `asm db downgrade`. `--to` accepts only revisions this
image knows below head, from `c131a001` on (`schema.downgrade_targets`); others
are usage errors (2), as is a non-TTY run without `--yes`. It takes the
migration lock, prints the dropped tables and answers `Schema is already at
<revision>.` when nothing is to do. A fresh database is refused (1). An interrupted
downgrade resumes when the same command runs again.

Stop ASM before running `asm db copy`. It copies users, grants, bans, tokens,
SSO identities and unexpired login-ledger rows (never `oauth_grants`; `--replace`
also deletes the target's) from SQLite at
`<DATA_DIR>/another_s3_manager.db` to PostgreSQL or MySQL. The target defaults
to `DATABASE_URL_FILE` or `DATABASE_URL`. Prefer the file to keep credentials
out of shell history. The source must be at this version's revision.
Confirm the destination and counts interactively or pass `--yes` (required
without a TTY). A nonempty target requires `--replace`, which deletes the
six data tables' rows in the same transaction as the verified copy. The
`app_config` rows travel with the data, byte for byte: a target holding only an
uninitialized control row counts as empty. Stored configuration is copied only with a key that
opens it (it may hold roles nobody can use: warnings), and a replaced one is named by mode
and generation in the confirmation. Schema
creation is separate, so a failed copy can leave an empty schema.
Start ASM with the target database selected. Keep the JWT secret, `DATA_DIR`,
`COOKIE_SECURE` and base path unchanged to retain existing sessions and tokens.
See [database setup](docs/database.md) for the `docker/docker-compose.postgres.yml`
and `docker/docker-compose.mysql.yml` overlays, secret files and recovery steps.

Configuration commands. Before the first start of 2.0 only `status`, `validate` and `export` do anything. Same exit codes; 2 also for a missing `--yes` without a TTY.
The first six are safe while ASM runs, the others need it stopped.

```bash
asm config status [--json] [--wait [SECONDS]]   # --wait: until the local ASM answers /health; exit 3 on timeout
asm config validate --from FILE [--legacy] [--managed]
asm config export --output FILE [--include-secrets] [--resolve-references] [--yes]
asm config apply --from FILE [--legacy] (--if-generation N | --force) [--endpoint-default strict] [--yes]
asm config set PATH --value-json FILE|- [--if-generation N] [--yes]
asm config approve-sse ROLE --endpoint URL|aws [--if-generation N] [--yes]
asm config switch-mode database|managed --from FILE [--yes]
asm config rekey [--yes]
asm config recover [--yes]
asm config prepare-rollback --to 1.8 --output FILE [--yes]
```

SQLite development commands:

```bash
# Generate a new migration from model changes
uv run alembic revision --autogenerate -m "describe change"

# Apply migrations (a database without accounts only, see c200a001)
uv run alembic upgrade head

# Rollback one step (from c200a001 only: asm db downgrade --to c180a001)
uv run alembic downgrade -1
```

FK enforcement is explicitly forced OFF for the duration of any migration run
(`migrations/env.py`), then verified clean afterwards via `PRAGMA foreign_key_check`
before the transaction commits. The whole SQLite run is one explicit transaction
(`BEGIN IMMEDIATE` right after that pragma), so an interrupted or failed run changes
nothing; a revision must not commit or change pragmas itself. FK off is a
migration-context-only setting: SQLite's
`render_as_batch` (needed for `drop_column`/`alter_column` on SQLite) implements those
ops by recreating the whole table — create new → copy rows → `DROP TABLE` old → rename
— and with FK enforcement on, that `DROP TABLE` fired every `ON DELETE CASCADE`
pointing at the recreated table, silently wiping unrelated child rows (e.g. a `users`
column drop/add used to wipe `user_roles`/`bans`/`api_tokens`). Runtime FK enforcement
(`database.py`'s connect-listener) is untouched — `upgrade head` / `downgrade -1` are
safe to run against a populated database.

## Development Commands

### Isolated real-IdP smoke (1.3.2)

See `docs/sso.md` (Keycloak first, then Authentik). The SSO overlay defines its
own image-based ASM; combine only `docker/docker-compose.minio.yml` and
`docker/docker-compose.sso.yml`, with `--project-directory .` and profile
`sso-smoke`. Never include ordinary `docker-compose.yml` or mount ordinary
`./data`. `ASM_SMOKE_IMAGE` must identify a tested remote-built OIDC image;
source mode uses native ASM + Vite without image/frontend builds. Both IdPs
remain running; provider selection recreates app only, with distinct ASM data.

Selected local offline checks, sequentially (never start the stack as a check):

```bash
uv run pytest -o addopts= tests/test_sso_smoke_fixtures.py
docker compose --project-directory . --env-file docker/sso/.env.example -f docker/docker-compose.minio.yml -f docker/docker-compose.sso.yml --profile sso-smoke config --quiet
uv run python scripts/smoke/check-sso.py --check-compose-bindings
```

Require Compose >=2.24.4 for MinIO `ports: !override`; the checker validates
fully merged JSON in memory without printing env/secrets. If manager-supplied
`docker/sso/.env.example` is absent, skip env-dependent checks explicitly and
report them pending. Fixture pytest does not prove running IdPs. Agents may start
the isolated SSO stand for a self-smoke when the task allows it; the owner accepts
both-provider release flows. Full suites, builds and fake-OP browser validation
remain remote CI obligations.

### Native development

```bash
# Install dependencies
uv sync

# Linter and formatting
uv run ruff check .
uv run ruff format .

# Context boundaries
uv run lint-imports

# Tests
uv run pytest --cov

# Run locally
JWT_SECRET_KEY=dev-secret uv run python -m another_s3_manager.main

# Docker
docker compose up --build
```

### Frontend Development

```bash
# Install JS deps (one-time, after each pull that touches frontend/package.json)
cd frontend && npm install

# Dev server with hot reload (proxies /api → http://localhost:8080)
cd frontend && npm run dev   # opens on http://localhost:5173

# Production build → bundles into ../src/another_s3_manager/static/app/
# Vendor libs are split into separate chunks (react / mantine / tanstack / icons / gsap)
# via `manualChunks` in `vite.config.ts` so browsers can cache them independently of
# our app code — main entrypoint stays under the 500 KB warning threshold.
cd frontend && npm run build

# Unit tests (Vitest)
cd frontend && npm test

# Type check
cd frontend && npm run lint

# E2E tests (Playwright) — requires `docker compose up` running on port 8080
cd frontend && npx playwright test
```

**Playwright E2E does NOT auto-start the backend** (no `webServer` in
`playwright.config.ts`). Run `docker compose up --build -d` first, otherwise
all E2E tests fail with connection refused. Override target via
`E2E_BASE_URL=http://otherhost:port npx playwright test`.

**Accessibility baseline:** `frontend/tests/e2e/a11y.spec.ts` runs axe-core
(via `@axe-core/playwright`) against every covered route and fails
the build on any `critical`/`serious` violation. WCAG 2.1 AA + best-practice
tags. `moderate`/`minor` are logged but non-blocking. See
[`docs/accessibility.md`](docs/accessibility.md) for the full route list, how
to fix common violations, and the rationale for our theme-level contrast
adjustments (`autoContrast: true` scoped to Button + Badge, plus the
`cssVariablesResolver` pins for dimmed / error / primary-hover, all in
`src/app/theme.ts` and locked by `frontend/tests/unit/themeContrast.test.ts`).

#### E2E specs that need a real S3 backend (MinIO)

`upload-delete.spec.ts` and `special-chars.spec.ts` exercise file
upload/download/delete against a live S3-compatible endpoint. To run them
locally, start an extra MinIO sidecar alongside the app:

```bash
# Bring up app + MinIO + auto-seeded e2e-test bucket
docker compose -f docker-compose.yml -f docker/docker-compose.minio.yml up --build -d

# One-time: add the role in Admin → Roles. MinIO has a private address, so a new
# installation needs ASM_ALLOWED_STORAGE_ORIGINS=http://minio:9000 in .env first.
#   name MinIO-e2e, type S3-compatible, endpoint http://minio:9000, path addressing,
#   access key minioadmin / minioadmin, selected bucket e2e-test

# Run the two specs
cd frontend && npx playwright test upload-delete.spec.ts special-chars.spec.ts
```

CI runs the same setup via `.github/workflows/ci.yml` `e2e` job — MinIO
booted with `docker run` (so we control the `server /data` CMD that GHA
`services:` can't override), seeded by the same `scripts/ci/seed-minio.sh`.

See [`docs/testing-backends.md`](docs/testing-backends.md) for the MinIO vs ministack (AWS-native assume_role / credentials) test backends.

Local dev requires both servers: backend on `8080` (FastAPI) + Vite on `5173`.
Vite proxies `/api` → backend, so the React app talks to the real backend during
dev. For production-like testing, run `npm run build` then visit
`http://localhost:8080/` (the FastAPI app serves the bundle directly).

**`COOKIE_SECURE=false` is required when running locally over HTTP** — without it
the browser drops the auth cookie.

### SPA serving (Phase 7)

The React SPA owns every path from `/` (the vanilla UI was removed in Phase 7;
old `/v2/*` URLs intentionally have no redirects and render the SPA's 404 page).
It is served by a single catch-all FastAPI route in `main.py` (not a
`StaticFiles` mount) registered at the very end of the file. **Route ordering
invariant: API routes → `/mcp` mount → SPA catch-all LAST** — the catch-all is
greedy, anything registered after it is unreachable. Unknown `api/`/`mcp/`
paths (plus bare `api`/`mcp`/`metrics`/`health`) get a JSON 404 from the
catch-all instead of index.html; a bare `/mcp` is served directly (the
`_mcp_canonical_path` middleware rewrites it to `/mcp/` before routing). The
route serves real files when they exist and falls back to `index.html` so
React Router handles client-side navigation. Files are loaded into memory and
returned via `Response` (not `FileResponse`) — kept as a small defensive
choice; SPA bundles are <1MB so the cost is negligible.

**Base path (ASM-86).** `BASE_PATH` (or s3manager `ROOT_URL` while compat is active) has
one syntax rule (`utils.normalize_base_path`, with `RESERVED_BASE_SEGMENTS`: a base may not
start with a first segment ASM serves itself; `tests/test_reserved_base_segments.py` keeps
the list complete) and one resolver (`config.resolve_base_path`, reads env; startup validates
it and request handling reads the cached `config.base_path()`, reset by startup and tests).
The strip rule has one home, `web_base.internal_path` (also used by the access-log filter);
`raw_path` is stripped segment by segment and keeps its own percent-encoding.
`web_base.BasePathMiddleware` is added last in `main.py` (outermost): it strips the base
when present (unstripping proxies) and leaves other paths alone (stripping proxies), so
every route and `request.url.path` guard sees the internal path; it prefixes
root-relative `Location` headers, so app code never adds the base to a redirect. FastAPI
`root_path` is not used: it would keep the base in `request.url.path` and bypass the MCP
kill switch and body guards. The SPA is built with Vite `base: "./"`; `serve_spa` always
injects `<base href="{base}/">` and `<meta name="asm-base-path">`, and the frontend reads it
in one place (`frontend/src/app/basePath.ts`: router basename, `withBase` for every server
URL, `storageKey` for local/session storage). `import.meta.env.BASE_URL` stays unused.

## Versioning

Version is derived from git tag via `APP_VERSION` env var. In local development — `dev`.

Release playbook: the PR rollback job tests the previous release automatically.
A release that adds stored state adds its rows to `scripts/ci/rollback-fixture.py`
(and extends `asm config prepare-rollback` if old releases refuse new keys). A release
that adds a revision sets `ROLLBACK_DB_REVISION` (the rollback step's env in
`ci.yml`) to the previous release's schema head; the job downgrades to it with
the current image before starting the previous one. A release
that intentionally breaks rollback says so in its spec, sets the `ROLLBACK_BASE`
repository variable and records it in the CHANGELOG. Repository variables are
managed in the infra repository's Terraform tfvars, never by hand in the GitHub
settings. ASM releases only from
`main`; backports are out of scope.

The documentation site (GitHub Pages) is published only with a release: after the Release workflow
succeeds for a `vX.Y.Z` tag, `docs.yml` builds the docs from that tag's commit and deploys them.
Docs merged to `main` wait for the next release; PRs still get a strict build check. To republish
a release's docs, run the Docs workflow manually with its tag.

## Environment Variables

| Variable                          | Required | Default                                 | Description                                                                                                                                                                                                                             |
| --------------------------------- | -------- | --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JWT_SECRET_KEY`                  | No       | generated                               | JWT signing secret. Unset: generated once into `<DATA_DIR>/jwt_secret` (0600, WARNING names the file); an explicit value always wins                                                                                                    |
| `PORT`                            | No       | `8080`                                  | Server port                                                                                                                                                                                                                             |
| `UVICORN_HOST`                    | No       | `0.0.0.0`                               | Server bind address                                                                                                                                                                                                                     |
| `LOG_LEVEL`                       | No       | `info`                                  | Logging level                                                                                                                                                                                                                           |
| `ADMIN_PASSWORD`                  | No       | `change_me_pls`                         | Admin password — seeds `admin` on first boot, re-applied on every restart while the env still governs it (see README "Admin password lifecycle")                                                                                        |
| `ADMIN_PASSWORD_FORCE`            | No       | unset                                   | One-shot override: `1`/`true`/`yes` forces `ADMIN_PASSWORD` to overwrite the admin password (even if set via UI/CLI) and hands governance back to the env. Remove after use                                                             |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | No       | `180`                                   | JWT expiration (minutes)                                                                                                                                                                                                                |
| `DISABLE_DELETION`                | No       | `false`                                 | Disable file deletion                                                                                                                                                                                                                   |
| `MAX_FILE_SIZE`                   | No       | `104857600`                             | Max upload file size (bytes, 100MB)                                                                                                                                                                                                     |
| `MOVE_MAX_OBJECTS`                | No       | `50000`                                 | Maximum unique objects per move; config `move_max_objects` overrides the environment. Enumeration stops immediately above this limit.                                                                                                   |
| `PRESIGNED_URL_DEFAULT_TTL`       | No       | `3600`                                  | Default presigned-URL lifetime (seconds). Overridable per link up to the max.                                                                                                                                                           |
| `PRESIGNED_URL_MAX_TTL`           | No       | `604800`                                | Max presigned-URL lifetime (seconds; 7-day SigV4 ceiling). Requests above this are rejected (400).                                                                                                                                      |
| `ENABLE_LAZY_LOADING`             | No       | `true`                                  | Enable lazy loading for file lists                                                                                                                                                                                                      |
| `AWS_REGION`                      | No       | from env                                | Default AWS region                                                                                                                                                                                                                      |
| `ASM_CONFIG_MODE`                 | No       | `auto`                                  | `auto` follows the recorded mode; on the first start a read-only file means `managed`, anything else `database`. A value other than the recorded mode stops startup (`asm config switch-mode`)                                          |
| `ASM_CONFIG_KEY`                  | No       | generated when needed                   | Fernet key(s) for stored credentials, the first one encrypts. Unset: `<DATA_DIR>/config.key` (0600). Back it up with the database                                                                                                       |
| `ASM_CONFIG_KEY_FILE`             | No       | unset                                   | Path of a file holding the key(s). Wins over `ASM_CONFIG_KEY`. An unusable value or file stops startup in database mode                                                                                                                 |
| `S3_FILE_MANAGER_CONFIG`          | No       | `./data/config.json`                    | Path to the configuration file: the source of the first import, or the authority in managed mode                                                                                                                                        |
| `DATA_DIR`                        | No       | `./data` (native), `/app/data` (Docker) | Data dir (SQLite DB + runtime data)                                                                                                                                                                                                     |
| `DATABASE_URL`                    | No       | unset                                   | SQLite file, PostgreSQL 15+ or MySQL 8.4+ URL. Unset or empty uses SQLite at `<DATA_DIR>/another_s3_manager.db`. An invalid URL stops startup.                                                                                          |
| `DATABASE_URL_FILE`               | No       | unset                                   | Path of a file holding the URL (Docker/Kubernetes secret). Wins over `DATABASE_URL`. Trailing newline removed. An empty or unreadable file stops startup.                                                                               |
| `ASM_DB_MIGRATE_ON_START`         | No       | `true`                                  | `false`: startup never creates or upgrades the schema, on any engine. It checks the schema and refuses to start unless it is up to date. Only `true` and `false` are accepted.                                                          |
| `SQLITE_JOURNAL_MODE`             | No       | `wal`                                   | SQLite journal mode (`wal`/`delete`). WAL removes reader/writer blocking but needs real POSIX locking + mmap; set `delete` if `DATA_DIR` is on NFS/SMB or a Docker Desktop bind mount on Windows/macOS                                  |
| `COOKIE_SECURE`                   | No       | `true`                                  | `Secure` flag on auth cookie. MUST be `false` on local HTTP, else browser drops the cookie                                                                                                                                              |
| `LOG_FORMAT`                      | No       | `text`                                  | Log output format: `text` or `json` (structured, for log aggregators)                                                                                                                                                                   |
| `ACCESS_LOG_EXCLUDE_PATHS`        | No       | `/,/health,/metrics`                    | Comma-separated paths whose successful (status < 400) `uvicorn.access` lines are dropped — silences health-check / uptime-monitor / Prometheus-scrape noise. Errors always logged; empty value logs all                                 |
| `METRICS_PASSWORD`                | No       | —                                       | Optional basic-auth password for `/metrics` (username `metrics`). If unset, endpoint is open                                                                                                                                            |
| `S3MANAGER_COMPAT`                | No       | `auto`                                  | `auto` reads cloudlena/s3manager variables as read-only roles when an s3manager-specific one is set; `off` ignores them. Any other value stops startup                                                                                  |
| `BASE_PATH`                       | No       | unset (root)                            | Serve under this path prefix, stripped or not by the proxy (`/teamx`). s3manager `ROOT_URL` is an alias while compat is active; both set and different, or an invalid value, stops startup                                              |
| `MCP_OAUTH_ENABLED`               | No       | unset (setting `mcp_oauth.enabled`)     | `true`/`false` only; overrides the `mcp_oauth.enabled` setting. Enabled needs `PUBLIC_URL` (https, plain http only on loopback)                                                                                                         |
| `ASM_ALLOWED_STORAGE_ORIGINS`     | No       | unset                                   | Comma-separated origins or `none`: strict checks on save and use. Unset or empty: strict on a new installation, private addresses stay allowed with a warning on an upgraded one. Proxied requests need a listed origin in strict mode. |
| `ASM_SSE_KEY_<ROLE>`              | No       | —                                       | SSE-C key (exactly 32 bytes) of the configured role whose upper-cased name, other characters as `_`, is `<ROLE>`. Never stored or logged; renaming the role changes the variable                                                        |

## Features

The [storage endpoint policy](docs/endpoint-policy.md) covers configured roles with
`endpoint_url` in both modes. Environment roles are exempt. Without an explicit list a new
installation is strict. An upgrade keeps private addresses through a signed exception in the
stored document, until an `asm config apply` with `--endpoint-default strict`. In managed mode the recorded origin
keeps them, and only `ASM_ALLOWED_STORAGE_ORIGINS` ends it.
Accounts owns the rules. Config validates changes without DNS. The S3 client
checks direct peers before TLS or request bytes and checks presigned hosts
before returning links. Proxy and browser DNS decisions are outside ASM.

- Multiple AWS account support (assume_role, profiles, direct credentials)
- S3-compatible services (MinIO, R2, Wasabi)
- JWT authentication via `httpOnly + Secure + SameSite=Strict` cookie + CSRF protection (`X-CSRF-Token` from `/api/me`)
- Web sessions are HS256-only JWTs with required account-generation and session-epoch claims; pre-1.3.1 cookies need one re-login. The cookie and every download-token source use the same Access validator.
- Admins can disable/enable accounts. Access serializes actor revalidation, self-protection, the last-enabled-local-admin guard and the mutation. Disable bumps the session epoch; Enable restores unrevoked MCP tokens but never old web sessions.
- Every real password-hash change (UI, admin reset, CLI, env sync, repository compatibility writers) atomically bumps the session epoch; no-op and provenance-only writes do not. A successful own-password change clears browser auth state and returns to sign-in.
- Logout always clears the ASM cookie. It does not revoke copied cookies, bump the epoch or sign out of the IdP.
- Automatic refresh of expired credentials
- Granular per-role, per-bucket access control
- Role-level delete permission: a role with `"allow_delete": false` blocks deleting (file, folder, move, move cleanup, MCP `delete_file` / `copy_object(delete_source)`) for everyone using it, admins included; before every destructive S3 HTTP attempt (including SDK retries), Storage reloads config and the current user by id and rechecks role grants, bucket access and the deletion gate through Access (every other S3 request has the same recheck without the deletion gate, see Contexts). Absent = allowed; any non-boolean value = denied. Overwriting a key by upload/copy is not covered. `POST /api/config` keeps the flag when the body omits it
- Brute-force defense: per-username ban (3 failed attempts → 1h ban). **Admins exempt** to avoid DoS on the predictable `admin` username — admin protection must come from deployment layer (see "Production deployment" in README). A ban answers exactly like a wrong password (401, same body, same hashing work via `passwords.verify_dummy_password`); only `as3m_auth_logins_total{result="banned"}` and the log tell them apart. `_login_attempts` is an LRU bounded at `MAX_TRACKED_LOGIN_USERNAMES`.
- `must_change_password` is enforced server-side: `access.require_password_current` (one home) refuses the account with `PASSWORD_CHANGE_REQUIRED`; the web adapter (`auth.require_password_current`) opens only `GET /api/me` and `PUT /api/me/password` (logout needs no session), MCP bearer auth refuses existing tokens until the change (they are not revoked). `/api/me` carries `password_policy` for the change page.
- `POST /api/login` and `POST /api/logout` depend on `auth.require_same_origin`: `Sec-Fetch-Site` decides when present (`same-origin`/`none`); else `Origin`/`Referer` must match the `Host` header (either scheme) or the `PUBLIC_URL` origin; no such header passes (non-browser clients). 403 `CROSS_SITE_REQUEST`.
- No application-level IP rate limit. Production exposure expects an authenticated reverse proxy (Cloudflare Access, Tunnel, WAF) — that's the right layer for IP-based throttling.
- Request bodies are bounded before any route parses them, with one routing table in `main.py` (`_has_dedicated_body_guard`): upload, `/mcp` POST and the move/folder/cleanup routes keep their own guards; `_RequestBodyLimit` caps every other body at 1 MiB (413). HTTP metrics label route-less requests `/mcp` or `<unmatched>`, never the concrete path.
- React SPA at `/`: collapsible sidebar with role/bucket tree, file browser (table+grid toggle, sortable columns — name/size/modified, both views — hover actions, bulk delete, drag-drop upload, preview modal, New folder, Move to… with an optional new name, multi-select and drag-and-drop moves reported in one move tray — there is no separate Rename action by design, since a move is copy + delete); sorting by size/date on a large (truncated) folder loads the whole level first so the order is exact.
- React admin pages on `/admin/*`: separate AdminLayout with grouped sidebar (ACCOUNTS: Users / Bans, INFRASTRUCTURE: Roles / Settings) reachable from "Admin Console" in UserMenu. Users page (CRUD + reset password + self-protect for delete/demote/reset). Bans page (view + unban). Roles page (table + create wizard with type-conditional credential fields + edit form, secret_access_key preserve-on-blank). Settings page (typed global settings, read-only in managed mode, MB↔bytes conversion preserves byte-precision when MB field unchanged). Backend endpoints unchanged from Phase 1; React pages reuse them via TanStack Query plus a small `update_user` self-demote guard.
- Self-service password change at `/change-password`: any authenticated user changes their own password via UserMenu → "Change password". Requires the current password (defence against stolen-cookie attacks) and rejects identical new password. Client-side validation: 8+ chars, confirm matches, current required.
- **Admin password provenance**: `users.password_set_via` (`env`/`ui`/`cli`/`unknown`) tracks who last set the `admin` password. A startup hook (`sync_admin_password_from_env` in `users.py`) re-applies `ADMIN_PASSWORD` on every restart while the environment still governs it, but never overwrites a password set via the UI or the CLI. `ADMIN_PASSWORD_FORCE=1` is the one-shot override back to environment management. Break-glass reset: `docker compose exec app python -m another_s3_manager.reset_admin_password` (interactive prompt, or `--yes` + positional password for non-TTY use). See README "Admin password lifecycle".
- **MCP server at `/mcp`** for AI agents (Claude Desktop, Cursor, Codex). Bearer auth via per-user MCP tokens; same role/permission model as web UI. `bucket_summary` tool gives agents a one-call bounded digest of any bucket (honest partial coverage on huge buckets); `list_files` page sizes are operator-bounded via `mcp_list_page_size`/`mcp_list_max_page_size`, the summary walk via `mcp_summary_max_keys`/`mcp_summary_prefix_scan_pages`; server-level instructions orient agents on connect (REST API is cookie-auth only — not usable with MCP tokens). `mcp_oauth.personal_tokens` (`all`/`admins`/`off`, default `all`; `access.pat_allowed` with `access.personal_tokens_policy`, the one rule) is checked on every PAT use (`PAT_NOT_ALLOWED`, HTTP 401 like every refused bearer: `mcp_server._BearerChallengeMiddleware` authenticates each `/mcp` request once through `access.authenticate_mcp_bearer` and answers `WWW-Authenticate`, with `resource_metadata` when `mcp_oauth.enabled`; the OAuth rules live in `access/oauth/`) and on create (403, owner of an admin issuance in the writer transaction); tokens are never revoked by it. `mcp_oauth` is operator-only: web saves keep it and refuse a change (`CONFIG_OPERATOR_ONLY`); `asm config set mcp_oauth…` or the managed file changes it. Every HTML response sends `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` (one home: the `_anti_framing` middleware in `main.py`); `/login`, `/oauth/consent` and `/oauth/error` also `no-store` and `no-referrer`. Self-serve token management at `/api-tokens` (UI labels them "MCP tokens"; URL kept for backwards compatibility). User can edit token metadata (name, read-only flag, max read bytes) without revoke + recreate. Admin can issue tokens on behalf of users. See `docs/mcp-setup.md`.
- **Prometheus metrics** at `/metrics` (optional basic auth via `METRICS_PASSWORD`). All application metrics are namespaced `as3m_`; runtime metrics (`process_*`, `python_info`) keep their standard names. Covers HTTP, auth, S3 ops/objects/bytes/errors, STS + credential refresh, MCP tool calls and guard denials, DB timings. Metric inventory + scrape config: `docs/observability.md`. Ships a ready-made Grafana dashboard (`docs/grafana-dashboard.json`) + a one-command local Prometheus/Grafana stack (`docker compose -f docker-compose.yml -f docker/docker-compose.observability.yml up`); dashboard invariants are guarded by `tests/test_grafana_dashboard.py`.

### React API surface

Folder moves use an in-memory registry in a single application process: at most 2 running jobs per user and 4 globally, with 8 copy workers per job. Preflights are limited to 10 per user per minute; requests contain at most 1,000 items and 256 KiB of JSON. Completed jobs expire after one hour; at most 200 are retained, with up to 1,000 failures each, served in pages of 100. Restarting loses the registry and no job auto-resumes. Until deletion starts the source remains complete; after deletion starts a complete copy exists at the destination. Internal reservations coordinate web/MCP writes, conservatively including source parents for marker writes and matching bucket names across roles/endpoints; external clients and separate processes/replicas are not coordinated. Job polling and cleanup use the stored role/bucket and re-check current access. Cleanup is available only before source deletion begins and skips destination objects with changed ETags. Multipart copies above 5 GiB preserve content metadata but do not copy tags; versioned-bucket deletions leave historical versions.

The React SPA consumes existing backend endpoints plus a small set added for SPA UX:

- `POST /api/buckets/{b}/folders?role=...` — create an empty folder marker; rejects file/folder name collisions. Requires cookie auth and CSRF, independently of the deletion gate.
- `POST /api/buckets/{b}/move/preflight?role=...` — validate and enumerate an immutable same-bucket plan, returning object/byte counts before writes.
- `POST /api/buckets/{b}/move?role=...` — start a background copy-then-delete job; requires a UUID `operation_id`, items and destination; optional `new_name` for a single item. Returns 202 `{job_id}`. Roles are required on all three bucket routes.
- `GET /api/jobs/{job_id}?failures_offset=0` — owner-only job progress and paginated failures; checks current role/bucket access.
- `POST /api/jobs/{job_id}/cleanup` — owner-only, CSRF-protected removal of unchanged partial copies from that job. Move and cleanup obey `DISABLE_DELETION` OR config `disable_deletion`, and the role's `allow_delete`.
- `GET /api/me` — extended to include `allowed_roles: string[]`, `role_permissions: {role: {delete: bool, presign: bool}}` (the role-level delete policy, already combined with the global flag, and whether temporary links work: false for SSE-C roles; the SPA reads both through `useRolePermissions`) and `disable_deletion: bool` (env `DISABLE_DELETION` OR `config.disable_deletion`, env wins; surfaces the flag so the React UI can disable Delete controls before the user clicks)
- `GET /api/buckets?role=...` — list buckets (already existed)
- `GET /api/buckets/{b}/files?path=...&role=...` — list files (already existed)
- `GET /api/buckets/{b}/files?...&client_load=1&search=<prefix>` — server-side name-prefix search: lists the current folder's immediate children (folders + files) whose name starts with `<prefix>`, case-sensitive, via S3 `ListObjectsV2(Prefix=…)`. client_load mode only (else 400). Powers the "Search on server" affordance shown when a folder is truncated.
- `POST /api/buckets/{b}/upload` — single-file multipart upload (already existed)
- `DELETE /api/buckets/{b}/files?path=...&role=...` — file or folder delete (already existed)
- `GET /api/buckets/{b}/download?path=...&role=...` — streamed download (already existed; cookie-auth proxy used by Download button)
- `GET /api/buckets/{b}/presigned?path=...&role=...&op=get[&expires_in=<seconds>]` — boto3 presigned GET URL. Lifetime defaults to `presigned_url_default_ttl` (config/env, default 1h); `expires_in` overrides it within `[60, presigned_url_max_ttl]` (else 400 `INVALID_EXPIRES_IN`). Returns `{url, expires_at, expires_in, warning?}` — `expires_in` echoes the granted TTL; `warning` is present for STS-backed roles (assume_role/profile) when the link outlives ~1h (it may expire when the role's session ends). Auto-applies a `; charset=utf-8` Content-Type override for known text extensions. Used by Copy URL (single + bulk, with a per-link "Valid for" override) and grid thumbnails. SSE-C roles get 409 `{code: "PRESIGN_UNAVAILABLE", message}`; the SPA disables Copy URL and shows thumbnails through the download route. `GET /api/config` never returns a role's `sse_kms_key_id`; it marks a stored one with `sse_kms_key_id_set: true`, and a blank or omitted key ID on save keeps the stored one; the write-only `sse_kms_key_id_clear: true` drops it (bucket default key). `toWritableConfig` strips the marker.
- `GET /api/admin/users` — list users with available roles (returns `{users, available_roles}`); each user's `allowed_roles` holds only roles present in config, grants to removed roles are listed in `missing_roles`
- `POST /api/admin/users` — create user (multipart Form); 400 `Unknown role(s): …` for role names not in config
- `PUT /api/admin/users/{u}` — update user (multipart Form, blocks self-demote); same unknown-role 400 when `allowed_roles` is sent
- `DELETE /api/admin/users/{u}` — delete user (blocks self-delete)
- `PUT /api/admin/users/{u}/password` — admin-reset another user's password (JSON `{password}`)
- `PUT /api/me/password` — self-service password change (JSON `{current_password, new_password}`); requires current password, rejects identical new password
- `GET /api/admin/bans` — list active bans (returns `{bans}`)
- `DELETE /api/admin/bans/{u}` — unban user
- `GET /api/config` — read whole config including derived `data_dir` / `current_role` / `is_read_only` and per-role `managed_by_env` (response-only; the SPA's `toWritableConfig` drops those roles from saves). A role without a bucket restriction shows `allowed_buckets: null`, also when a 1.x file says `[]`
- `GET /api/config/export` — `config.redacted.json` in the schema-2 form with `"redacted": true`: no credentials, `sse_kms_key_id_set` marks a left-out KMS key ID, roles set by environment variables are left out. Not a backup
- `GET /api/app-info` — public; includes `cookie_secure` so the sign-in page can explain a dropped cookie over plain HTTP
- `POST /api/config` — write config; React strips derived fields via `toWritableConfig()` to avoid persisting runtime values. New role names must be unique, without commas or surrounding whitespace. Grants (`user_roles`, `default_role`) for added and removed names are pruned in the same transaction, so a re-created name never inherits old grants. Everywhere else a non-admin's grants are filtered by the current config (`users.effective_allowed_roles`); startup only logs dangling grants
- Both `/api/config` routes are versioned. GET answers `schema_version: 2`, `generation` (a string; null for a managed file), in database mode `ETag: "asm-config-<generation>"`, per-role `available` / `unavailable_code`, and for admins `configuration` (`mode`, `endpoint_policy`, `key_state`, `warnings`: `ENDPOINT_COMPATIBILITY`, `SOURCE_IGNORED`, `PLAINTEXT_BACKUP`), with stored settings also `unavailable_reason` and `sse_approved`; an unusable role is shown to admins as stored and goes back unchanged. POST takes an optional `If-Match`: another current version is 412 `CONFIG_CONFLICT` with `current_generation`; without the header the save applies over whatever is stored. It answers with the new `generation`, the ETag and `config`: the GET answer (`main._config_view`) for the snapshot it has just published (`Publication.snapshot`), not a second read. Errors are `{code, message}` with fixed texts, statuses in `main._CONFIG_ERROR_STATUS`; in managed mode every save is 403 `CONFIG_MANAGED`. A POST without `schema_version` that would leave a No buckets role unrestricted (`allowed_buckets` omitted, `null` or `[]`) is `CONFIG_VERSION_REQUIRED`, while an explicit list of buckets is accepted
- SPA side: `features/admin/configState.ts` reads that state, `useConfigEditor` is the only way Settings and Roles save. It keeps the document a draft started from, sends its generation and blocks further saves after a conflict until the admin reloads. After a successful save the page installs `config` from the answer as it is; never rebuild it in TypeScript, or the next save restores what the server pruned; `CONFIG_*` load errors hide or lock the form and keep the draft
- `GET /api/me/tokens` — list authenticated user's active MCP tokens (table `api_tokens` kept for backwards compatibility)
- `POST /api/me/tokens` — create MCP token (returns plaintext token once; stored as SHA-256 hash)
- `PUT /api/me/tokens/{id}` — update editable metadata (`name`, `is_read_only`, `max_read_bytes`); 400 on empty body / out-of-range, 404 on missing/revoked, 409 on name collision
- `DELETE /api/me/tokens/{id}` — revoke own token
- `GET /api/admin/tokens` — admin list of all tokens with owner info
- `POST /api/admin/tokens` — admin create token on behalf of any user
- `PUT /api/admin/tokens/{id}` — admin edit any user's token metadata (returns `owner_username` alongside the standard token shape)
- `DELETE /api/admin/tokens/{id}` — admin revoke any token
- `/mcp/*` — MCP server (Bearer token auth via `Authorization: Bearer as3m_...`; same role/permission model as web UI; see `docs/mcp-setup.md`)
- `/metrics` — Prometheus exposition format (optional basic auth via `METRICS_PASSWORD`)

## Deployment

### Local dev

```bash
# One-time setup
cp .env.example .env
# Edit .env, paste output of: python -c 'import secrets; print(secrets.token_urlsafe(32))'

# Run (every time)
docker compose up --build
```

`docker-compose.yml` bind-mounts `./data` so the SQLite DB and the configuration key stay
visible in your IDE. An `init-data` sidecar fixes ownership for the non-root app
container before startup — no manual `chown` needed.

For native dev (no Docker, fastest iteration):

```bash
JWT_SECRET_KEY=dev-secret uv run python -m another_s3_manager.main
```

To mount your host `~/.aws` for SSO profiles, uncomment one of the optional
volume lines in `docker-compose.yml` (Linux/macOS or Windows variant).

### Self-host

Use `docker-compose.example.yml` — pulls a published image from GHCR, no source clone needed.
Copy to a server, set `JWT_SECRET_KEY`, run.

### Kubernetes

Container is k8s-ready: a `config.json` mounted read-only (ConfigMap or Secret) selects managed mode
on the first start, and replacements of the mount are followed without a restart. Credentials may be
`${NAME}` references there. Keep a PVC at `DATA_DIR`
on all engines and run one replica. Use a mounted Secret for `DATABASE_URL_FILE`.
s3manager env roles work unchanged with a read-only ConfigMap
(they live in memory only). Helm charts for kruchenburger services live in a separate
repo: [github.com/kruchenburger/helm](https://github.com/kruchenburger/helm) (in progress).
