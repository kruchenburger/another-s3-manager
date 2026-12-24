# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking changes

- **Settings move from `config.json` into the database.** The first start imports a
  writable `config.json` and renames it to `config.json.migrated.bak`. Editing the
  file afterwards changes nothing: use the admin pages or `asm config`. Accounts and
  role grants stay as they are. A file that can't be imported, or a configuration key that
  can't be read or created, stops the start before the database changes, so 1.8 still starts
  on the same data. If the first start stops after the database was upgraded, the message names
  the commands that go back to 1.8.
- **A read-only `config.json` stays in charge** (managed mode), for example a mounted
  ConfigMap. ASM follows its changes without a restart and never writes it; the admin
  pages only show it. A file that becomes invalid or disappears is never replaced by
  defaults or by older settings: ASM answers 503 with the reason until it is fixed. What happens to the
  grants of removed roles does not change. `ASM_CONFIG_MODE=database` or `managed`
  chooses explicitly.
- **New installations refuse storage on private addresses** until
  `ASM_ALLOWED_STORAGE_ORIGINS` lists them, for example `http://minio:9000`.
- **Upgraded installations keep access to private addresses**, with a warning in the
  log and on the Settings page. To end it, set `ASM_ALLOWED_STORAGE_ORIGINS`, or run
  `asm config apply --from FILE --if-generation N --endpoint-default strict` (`--force` instead of
  `--if-generation N` skips the check for newer changes). In managed mode only
  `ASM_ALLOWED_STORAGE_ORIGINS` ends it. Switching to managed mode, or going back to 1.8 and
  upgrading again, allows private addresses again on an upgraded installation.
- **An empty `allowed_buckets` list means No buckets** in settings with
  `"schema_version": 2`. In a `config.json` without it `[]` still means every bucket, and the
  import keeps that meaning. A script that saves settings without `schema_version` is refused
  when it would open a No buckets role.
- **An SSE-C role in the database needs the operator's approval** before ASM sends its key:
  `asm config approve-sse ROLE --endpoint URL`. The import approves the roles whose key
  is set at that moment. Changing the connection of a role needs a new approval. Roles in a
  managed file need none.
- **Back up the configuration key together with the database.** Stored credentials are
  encrypted with `config.key` in `DATA_DIR`, or with `ASM_CONFIG_KEY` /
  `ASM_CONFIG_KEY_FILE`. Without the key, only the roles that hold a credential stop working.
- **Downloads of the settings in the browser contain no credentials.** A complete copy is
  `asm config export --include-secrets`.
- **Without `DATA_DIR`, a `data_dir` in `config.json` that names another directory stops the
  start.** Set `DATA_DIR` to the line that the message shows before you upgrade.
- **ASM stops when its data directory can't be written to any more.** Without `DATA_DIR` it
  used to continue in another directory, with an empty database. Restore the access or set
  `DATA_DIR`.
- **A `config.json` inside the application package is used for the first start only.** If
  `S3_FILE_MANAGER_CONFIG` names a file that later disappears, the one in the package no longer
  replaces it. The exception is an installation whose first start took the package file in
  managed mode: it keeps following that file until there is a usable one at the configured path.
- **Scripts that call `/api/config`:** the `detail` of a `CONFIG_INVALID` answer is now an object
  with `code` and `message`, not a text. A body that is not valid JSON answers 400
  `CONFIG_INVALID_JSON` instead of 422. A change of a setting that only the operator may change
  answers 422 `CONFIG_OPERATOR_ONLY`, and every save in managed mode 403 `CONFIG_MANAGED`.
- **The sign-in policy is the operator's.** `auth.local_login` and `auth.oidc`, the SSO mapping
  rules included, can't be changed through `POST /api/config` any more. Change them with
  `asm config` or in the managed file. A save that keeps or omits them works as before, and
  removing a role still takes it out of the mapping rules.
- **A password reset revokes personal MCP tokens.** A reset by an administrator or with
  `reset_admin_password` revokes all personal tokens of the account. Changing your own password
  keeps them. A start that applies a new `ADMIN_PASSWORD` is a reset too.
- **Changing the mode and maintenance of the key need downtime**: stop ASM for
  `asm config switch-mode`, `rekey` and `recover`.
- **Going back to 1.8** needs a current plaintext export and a schema downgrade, both
  with the new image and ASM stopped: `asm config prepare-rollback --to 1.8 --output FILE`, then
  `asm db downgrade --to c180a001 --config-file FILE`. Start 1.8 with the
  `S3_FILE_MANAGER_CONFIG` and `DATA_DIR` that `prepare-rollback` prints (without `DATA_DIR`, 1.8
  looks for its data beside the new file), and with `ASM_ALLOWED_STORAGE_ORIGINS` as
  `prepare-rollback` prints it (`none`, or your list) if private addresses were refused: 1.8
  allows them by default. See [Going back](docs/database.md#going-back).

### Added

- **`asm config`**: `status`, `validate`, `export`, `apply`, `set`, `approve-sse`,
  `switch-mode`, `rekey`, `recover` and `prepare-rollback`. `status --json` gives the generation
  as text, as the web API does.
- **Two admins no longer overwrite each other.** A save over settings that somebody else has
  changed is refused, and the page says so.
- **No buckets** is a choice of its own in the role form, next to All buckets and
  Selected buckets.
- `asm config rekey` and `recover` write a log line with the new generation and the number of
  credentials and approvals concerned.
- The Settings page names the roles whose endpoint URL may contain a credential, because the
  downloaded settings keep that URL as it is.
- A managed file can take credentials from the environment: write `${NAME}` as the
  value of `access_key_id`, `secret_access_key` or `sse_kms_key_id`.
- The plaintext `config.json.migrated.bak` is private (0600), and the Settings page warns until
  you secure or remove it. The start that imports the file also logs a warning with its full path.
- `asm config status --wait [SECONDS]` waits until ASM in the same container answers `/health`,
  then shows the status (exit code 3 on timeout). While ASM upgrades the database, `asm config`
  commands say that it may still be starting.
- The log says when ASM starts, upgrades or checks the database schema and imports the
  configuration.
- The documentation has a Kubernetes example of the startup, readiness and liveness probes.
- ASM starts much faster under a small CPU limit: the image ships compiled Python files.
  It is about 11 MB larger to download.

### Changed

- **Database schema `c200a001`.** The upgrade adds one internal table on SQLite,
  PostgreSQL and MySQL. Accounts, tokens and connected MCP apps are untouched, also when you go back.
- One damaged or incomplete role makes only itself unavailable; the others keep working. The
  first start imports an incomplete role, names it in the log, and you complete it on the Roles page.
- **A configuration file from 1.x keeps the settings it had in 1.8.** In a file without
  `schema_version`, a limit, password rule, extension list, MCP setting or link validity keeps the
  value that 1.8 worked with, also one that the Settings page would refuse today, such as a file
  size limit of 512 bytes. Where that value differs from what the file says (`null`, a number
  written as text, a default link validity above the maximum), the log names the setting and the
  value. Only what 1.8 could not work with is refused, such as `move_max_objects: 0` or a password
  rule that isn't a number.
- **A file with `"schema_version": 2` is checked like settings saved in the browser**, and the
  message names a wrong setting.
- A refused setting stops the first start before anything changes when the file is imported. In
  managed mode ASM starts and answers 503 until the file is corrected; only unsafe role encryption
  or an invalid role name stops that start.
- Turning off writes via MCP also stops an upload, copy or delete that an agent has already started.
- Settings that only the operator may change (`mcp_oauth`, `auth.oidc.email_linking`) are
  changed with `asm config set`, or in the managed file.
- ASM no longer starts when `users.json` or `bans.json` of a pre-1.0 installation
  is waiting to be imported and cannot be read. It used to log a warning and start
  with a new default admin instead of your accounts.
- **Withdrawn access stops an operation that is already running.** ASM now checks
  the account, the role, the bucket and the role's storage settings before every
  request it sends to S3, not only when the operation starts. A long listing, an
  upload in parts, a retry or the start of a download ends at the next request
  after you disable the account, remove the grant or narrow the role's buckets.
  A download whose data is already flowing finishes.
- **A role whose storage settings change stops the operations that use it.** They
  answer 409 `ROLE_CHANGED` ("This role changed during the operation. Start the
  operation again.") instead of continuing against the new storage or with the old
  secret key. A bucket list that is being read answers the same when the role stops
  allowing every bucket. Before, only
  moves, deletes and copies did. The message for moves changed too.
- When an upload in parts is stopped this way, or because the settings can't be read, ASM may not remove the parts it
  already sent. The error then says that an unfinished multipart upload was left
  in the bucket.
- A move that loses access right after copying an object can't confirm the copy.
  Cleaning up then reports that copy and leaves it in place.
- Every MCP tool reports `ROLE_CHANGED` and `ACCESS_DENIED` by name, and
  `read_file` reports access lost between its requests as `ROLE_NOT_ALLOWED` or
  `BUCKET_NOT_ALLOWED` instead of `INTERNAL_ERROR`.
- Any change of the settings, such as a new secret key for a role, reconnects the
  roles on their next use. After an edit by hand of the secret key alone, ASM could
  keep using the old key until a restart.

- **Settings → Download redacted config** replaces "Download config (JSON)". The
  file `config.redacted.json` leaves out every credential: secret access keys are
  omitted and a KMS key ID is only marked as set. It is not a backup.
- The Roles table scrolls sideways on narrow screens.

### Fixed

- The Save bar of the Settings page was mostly off the screen on phones.
- A slow database no longer holds up every other request, `/health` included, while ASM reads
  the settings or an account.
- A slow or unreachable storage endpoint no longer holds up requests to other
  roles while ASM connects to it.
- Importing the old `users.json` and `bans.json` could lose bans: if ASM stopped
  after the users were saved, the next start skipped the bans file and the banned
  users could sign in again. Both files are now checked first and imported
  together, or not at all.
- An interrupted schema upgrade on SQLite could leave a new table behind, and
  every later start failed with "table already exists". The upgrade is now all or
  nothing, and it cleans up after an interrupted upgrade to 1.8.0.
- An interrupted `asm db downgrade --to c131a001` on MySQL could leave a database
  that no command accepted. When it starts at the new schema, run the same command
  again to finish it.

## [1.8.0] - 2026-12-18

### Added

- **MCP apps connect by signing in through ASM** (OAuth for `/mcp`, off by
  default). With `mcp_oauth.enabled` and an https `PUBLIC_URL`, an app needs
  only the server address: it opens a browser, the person signs in the way
  they sign in to the web UI (SSO, or a password where `LOCAL_LOGIN` allows
  it) and approves the app, which then acts with that person's current roles.
  Claude Code, Claude.ai and Claude Desktop, VS Code and ChatGPT connect on
  their own (`trusted_client_hosts`); Cursor, MCP Inspector and other apps
  need one `mcp_oauth.clients` entry from the admin. A connection lasts
  `grant_days` (7 by default) from approval, not extended by use. Every request
  re-checks the account and the server's policy, so Disable, a password change,
  unlinking SSO, a tightened `LOCAL_LOGIN` (for apps approved with a password),
  expired SSO access or a removed client end it at once. Turning OAuth off
  pauses connections instead of deleting them. Setup:
  [MCP client setup](docs/mcp-setup.md#connect-by-signing-in), settings:
  [MCP for AI agents](docs/mcp.md#sign-in-through-asm-oauth).
- **Approval page.** It shows the app (known, added by your administrator, or
  unknown), where access goes, the account you are signed in as ("Not you?"
  switches it) and when the connection ends. Admins are warned that the app
  sees every bucket they can. If nobody is signed in, the sign-in page says
  that an app's request is waiting. "Allow this app to change and delete files" is
  always shown and unticked, so an app is read-only unless you tick it; a
  read-only app that tries to write gets `READ_ONLY_GRANT`. Approving needs a
  sign-in from the last 15 minutes ("Confirm it's you"). Expired, already
  answered and refused requests explain what happened and what to do; so does
  `/oauth/error`.
- **Connected apps** on the MCP tokens page, above the personal tokens: each
  app's access, where it sends access, last use, effective expiry and state
  (active, paused while OAuth is off, expired, or ended with the reason), with
  Disconnect. Working apps come first, newest connected on top.
- **Limit who may use personal MCP tokens.** `mcp_oauth.personal_tokens` is
  `all` (default), `admins` or `off`. A token its owner may not use answers
  `PAT_NOT_ALLOWED` and tells them to connect with SSO; creating one answers 403. Tokens are never revoked by the setting: switching back makes them work
  again. The MCP tokens page explains a refused token with a banner
  and shows it as "Turned off".
- **`asm db downgrade --to <revision> [--yes]`** downgrades the schema for an
  older release, with ASM stopped, and prints what it dropped.
- `MCP_OAUTH_ENABLED` overrides `mcp_oauth.enabled`. `/api/me` reports `mcp`
  (`enabled`, `connect_apps`, `personal_tokens`) and `session_amr`. The
  `as3m_mcp_oauth_events_total` counter covers every sign-in event.

### Changed

- **`/mcp` answers HTTP 401 for a refused bearer** (missing, unknown, expired
  or revoked token, `PAT_NOT_ALLOWED`, password change required) with
  `WWW-Authenticate: Bearer`, instead of a tool error inside an MCP response.
  The body keeps the MCP code and message. With OAuth on, the challenge names
  the protected resource metadata URL so apps can start the sign-in.
- **PostgreSQL and MySQL databases upgrade in place.** A server database
  created by 1.7.x is upgraded on start (or by `asm db migrate` with
  `ASM_DB_MIGRATE_ON_START=false`) instead of being refused as "created by a
  newer ASM". The new schema `c180a001` adds one table for connected apps;
  `asm db status` counts it and `asm db copy` never copies it.
- **`asm db copy` refuses a target behind this release** before writing
  anything: run `asm db migrate` against it first.
- A base path may no longer start with `oauth` or `.well-known`.

### Security

- **Personal tokens no longer have to bypass SSO.** With
  `personal_tokens: admins` only admins keep a token that works without the
  IdP; everyone else connects apps through SSO, so removing someone from the
  IdP ends their MCP access within `grant_days` (Disable in ASM ends it at
  once).
- Refresh tokens are stored only as SHA-256 hashes and rotate on every use; a
  replaced refresh token (outside a 30-second window for concurrent refreshes,
  which issues nothing) or a used authorization code presented again ends the
  connection.
  Access tokens are bound to `PUBLIC_URL` and checked against the stored grant
  on every request. Authorization requests and codes live only in memory, and
  every redirect is an exact registered URI.
- **Pages refuse to be framed.** Every HTML page ASM serves, including sign-in
  and the approval page, sends `Content-Security-Policy: frame-ancestors 'none'`
  and `X-Frame-Options: DENY`.

### Upgrade notes

- The schema upgrade runs on start on every engine; with
  `ASM_DB_MIGRATE_ON_START=false`, run `asm db migrate` first
  ([Upgrade from 1.7.x](docs/database.md#upgrade-from-17x)).
- Under a base path, route `/.well-known/oauth-authorization-server/<prefix>`
  and `/.well-known/oauth-protected-resource/<prefix>/mcp` from the host root
  to ASM before turning OAuth on ([path prefix](docs/path-prefix.md#single-sign-on-and-mcp-apps)).
- `BASE_PATH` may no longer start with `oauth` or `.well-known`: such a prefix
  now stops startup. Choose another prefix before upgrading.
- Changing `PUBLIC_URL` ends every connected app: people connect again.
- An app that still sends a personal token never offers the sign-in: remove
  the `Authorization` header and add the server again.
- Rolling back to 1.7.x: stop ASM, run `asm db downgrade --to c131a001 --yes`
  with this image, then start 1.7.x. The downgrade drops connected apps.
  **Rolling back re-enables every personal token**, because 1.7.x ignores
  `mcp_oauth.personal_tokens` ([Going back](docs/database.md#going-back)).

## [1.7.1] - 2026-12-17

### Security

- **MCP calls are authorized per request.** Every MCP request is now checked
  against the Bearer token it carries. Before, tool calls were authorized with
  the token of the request that opened the MCP session, so anyone who learned a
  session id could call tools as that session's owner without a token, and a
  session opened without a token refused later calls that carried a valid one.
  The `/mcp` endpoint is now stateless: it creates no sessions (so there is
  no session map to grow), ignores a session id a client still sends, and
  answers `405` to session `DELETE`. MCP clients keep working without
  changes. The MCP SDK no longer logs session ids at INFO.

### Changed

- The CI rollback check applies the 1.6 config refusal and downgrade transform
  only when the previous release is older than 1.7.0.

## [1.7.0] - 2026-12-16

### Added

- **Link local accounts to SSO (ASM-91).** Admins link an existing local
  account to its SSO identity from the user drawer, so people keep their
  grants and MCP tokens when an instance moves to single sign-on, even when
  local usernames are not emails:
  - **Merge** an SSO account that a first SSO sign-in created next to the
    local one. The duplicate is deleted (its roles are not transferred, its
    tokens are revoked); the local account becomes SSO-only, keeps its tokens
    and, in `sync` mode, waits for its next SSO sign-in before they work.
    Merging into an admin needs the duplicate's username typed in.
  - **Pre-link** a non-admin local account to the email its first SSO sign-in
    will carry, for 1–180 days. Only an ID token with that address and
    `email_verified: true` consumes it. It needs the new file-managed
    `auth.oidc.email_linking: true` (default `false`), which asserts that the
    IdP verifies addresses; matching is ASCII-only and case-insensitive. A
    password change or reset, console `--local` or Disable voids the link.
  - **Unlink** back to a local account with a temporary password (all its
    tokens are revoked), **cancel** a pending link, or **remove** an identity
    left by console `--local` recovery.
  - The last enabled local admin can never be linked, nothing links
    automatically and users cannot link themselves. Every action previews its
    consequences and is refused if the account changed in between. See
    [Migrating existing local users](https://kruchenburger.github.io/another-s3-manager/sso/#migrating-existing-local-users).
- New SSO accounts store their verified email, so admins see it when merging.
- **`admit: true` mapping rule (ASM-92).** A matching user may sign in without
  any role, then sees "No access yet. Ask an administrator to grant you
  access." In a rule with roles, `admit` only adds eligibility. Deleting a
  role no longer drops a rule that still admits.

### Changed

- Admin user list responses carry each account's SSO link state and are sent
  with `Cache-Control: no-store`.
- Creating, editing and revoking an MCP token re-checks the acting account
  (identity, session, enabled, password change, admin rights) in the same
  database transaction, so a request from a session that just ended is refused.
  An admin issuing a token on behalf of a user also names that user: if the id
  now belongs to another account, the token is refused instead of going to it.
- Issuing an MCP token from a user's card preselects that user.
- The home page says "No access yet" instead of "Pick a role" when a non-admin
  account has no roles.
- The role form and the roles table say that an empty bucket list means all
  buckets.
- CI checks rollback to the previous published release automatically instead
  of a fixed 1.4.2, with release-specific rows from
  `scripts/ci/rollback-fixture.py`. **Rolling back to 1.6** needs `admit` and
  `email_linking` removed from `config.json` first; the
  [SSO guide](https://kruchenburger.github.io/another-s3-manager/sso/#rolling-back-to-16)
  has the script.

## [1.6.0] - 2026-12-15

### Added

- **Resizable sidebar (ASM-90).** Drag the file-browser sidebar's right edge to
  make it 200–480 px wide (at most half the window), so long role and bucket
  names fit. The width is remembered per browser; double-click the edge to go
  back to 260 px. The edge is a keyboard-focusable separator: arrow keys change
  the width, Home/End jump to the limits and Enter resets it. Collapsing still
  shrinks the sidebar to icons and expanding restores the chosen width.

## [1.5.0] - 2026-12-13

### Added

- **PostgreSQL and MySQL (ASM-87).** Users, grants, bans, tokens and SSO
  identities can live in PostgreSQL 15+ or MySQL 8.4+ instead of the default
  SQLite: set `DATABASE_URL` (or `DATABASE_URL_FILE`, which wins). MariaDB is
  refused. On an empty database ASM creates and verifies the schema under a
  migration lock; writers are serialized across connections. One image ships
  both drivers. SQLite stays the default and is unchanged, so rolling back to
  1.4.2 on SQLite keeps working. See [database setup](https://kruchenburger.github.io/another-s3-manager/database/).
- **`asm` console command.** `asm db status` shows the target, schema revision
  and row counts without writing; `asm db migrate` creates or upgrades the
  schema; `asm db copy` moves a stopped SQLite database to PostgreSQL or MySQL
  in one verified transaction (`--replace` to overwrite, `--yes` without a TTY)
  and refuses if the source changes during the copy.
- `ASM_DB_MIGRATE_ON_START=false` makes startup only check the schema and stop
  with the command to run.
- Compose overlays `docker/docker-compose.postgres.yml` and
  `docker/docker-compose.mysql.yml`, and a [storage endpoint policy](https://kruchenburger.github.io/another-s3-manager/endpoint-policy/)
  page.

### Changed

- New usernames and new role names saved through the web API can contain up to
  255 characters. These names and new or renamed MCP token names cannot contain
  a NUL character. Existing SQLite names and environment roles keep working.

### Fixed

- Concurrent token requests now respect the ten-token limit. Role pruning and
  first-time admin creation also take the database writer lock.
- Concurrent sign-in failures count toward the same user's ban. Banning or
  unbanning one user preserves other active bans, and a user promoted to admin
  before the ban is written stays exempt.
- OIDC callbacks reject transactions that expire while waiting for the writer lock.

### Security

- **Storage endpoint policy (ASM-88).** ASM checks new and changed file-role
  endpoints on save and checks the actual peer of every new direct S3 connection
  before TLS or request data. This prevents DNS rebinding on direct connections.
  File roles pointing to link-local addresses such as `169.254.x.x` or cloud
  metadata hosts stop working, even if listed. If intentional, define the role
  through s3manager environment variables. Environment roles and roles without
  an explicit `endpoint_url` are exempt.
- **Upgrading to 1.5.0.** Compatible mode keeps private MinIO endpoints,
  `http://minio:9000`, `http://localhost:9000` and `HTTPS_PROXY` working.
  A web admin can still send signed requests to private and loopback hosts
  and receive their well-formed S3 error messages. Review the origins in the
  startup warning before setting `ASM_ALLOWED_STORAGE_ORIGINS` to a
  comma-separated list of trusted origins or `none`. In 2.0.0, leaving it
  unset will block private destinations by default.
- Proxies resolve destinations themselves. ASM cannot detect rebinding through
  a proxy. Compatible mode permits proxied requests after checking literals
  and metadata names. Strict mode requires a listed origin for proxied requests.
  ASM checks the host of each presigned link before returning it, but the
  browser resolves it again later.
- OIDC discovery and the storage endpoint check treat IPv6 addresses that
  embed an IPv4 address (NAT64 `64:ff9b::/96`, 6to4, Teredo, IPv4-compatible)
  by the embedded address, so a NAT64 path to a private network is refused.

## [1.4.2] - 2026-12-13

### Fixed

- MCP `upload_file` now stores the same `Content-Disposition` as the web upload
  for extensions in `upload_inline_extensions`.
- MCP `list_files` with `recursive=true` no longer skips keys when a listing spans
  several pages: each S3 request now asks only for what is left of `max_keys`, so
  following `next_continuation_token` returns every key exactly once (before, 2 200
  keys at `max_keys=1500` came back as 1 700). A last page that is exactly full now
  reports `is_truncated: false` instead of `true` without a token.
- Storage errors are classified in one place for the web UI and MCP: a missing bucket
  is `S3_NOT_FOUND` in MCP too (was `INTERNAL_ERROR`), and MCP tells a bucket refusal
  from a role refusal by the access check's code, not by the word "bucket" in the text
  (a role named like a bucket was reported as `BUCKET_NOT_ALLOWED`).
- `GET /api/buckets/{bucket}/presigned` with an empty `path` answers 400 instead of 500.
- Downloading an SSE-C object through a role without its customer key answers 409 with
  a message naming the cause instead of 500.

### Security

- A role's `allowed_buckets` must be a JSON list of bucket names (or `null`/`[]` for every
  bucket). A string such as `"prod-data"` used to match any bucket whose name is a substring
  of it; now it is refused with HTTP 422 on save, and a `config.json` with one returns 503
  until fixed. Names are trimmed and lowercased; duplicates and invalid names are refused.

- The console password recovery (`reset-admin-password`, legacy and `--local` modes) now
  enforces a password policy even when `config.json` can't be read: it falls back to the
  default policy (8 characters, upper, lower, digit) instead of skipping the check.
- Every request body is now capped before the route parses it. JSON and form routes,
  login included, answer 413 above 1 MiB (declared `Content-Length` refused without
  reading, chunked bodies counted on the wire); before, an anonymous client could push an
  unbounded body into memory or the temp directory. Uploads, `/mcp` and the move routes
  keep their own limits.
- Requests that match no route (anonymous `GET`/`DELETE /mcp/<anything>`, unknown paths)
  are labelled `path_template="/mcp"` or `"<unmatched>"` in the HTTP metrics instead of
  their concrete path, so they can no longer mint unbounded Prometheus series.

- MCP `read_file` enforces the token's read cap (`max_read_bytes`, capped by
  `mcp_global_max_read_bytes`) on the read itself, not only on the size a HEAD
  reported: the GET asks for the first cap+1 bytes and ASM reads no more than that
  from the stream, so an object that grows or is replaced between the HEAD and the GET
  is refused with `FILE_TOO_LARGE` instead of being loaded into memory in full. The
  binary-detection sample read is bounded the same way.

- A storage endpoint that answers with something other than S3 XML (for example a
  role whose `endpoint_url` points at an internal HTTP service) no longer has that
  response echoed back in web or MCP errors: the answer is a fixed "could not read"
  message (HTTP 502), and only the error class is logged. Connection errors name the
  endpoint's scheme, host and port, never the request path.
- Starting an SSO login no longer writes a server-side record, and the 10,000-record
  cap on pending SSO logins is gone: about 17 anonymous requests per second to
  `GET /api/auth/oidc/login` could keep that cap full and lock every user out of SSO.
  The signed transaction cookie already carries the state, nonce and PKCE verifier;
  ASM now records a state only when a callback consumes it, so each state still works
  once, across restarts.
- A banned account now gets the same 401 "Incorrect username or password" as a wrong
  password, after the same hashing work, so the sign-in page no longer reveals which
  usernames exist. The in-memory failed-attempt tracker is bounded (10,000 usernames).
- "Require password change" is now enforced by the server: until the password is
  changed, the session may only read `/api/me`, change the password and sign out
  (403 `PASSWORD_CHANGE_REQUIRED` otherwise), and the account's MCP tokens are refused
  with the same code. `/api/me` now carries the password policy for the change page.
- Sign-in and sign-out refuse cross-site requests (`Sec-Fetch-Site`, else
  `Origin`/`Referer` against the host or `PUBLIC_URL`; 403 `CROSS_SITE_REQUEST`),
  closing login CSRF and forced logout.

## [1.4.1] - 2026-12-13

### Added

- Server-side encryption per role: SSE-S3, SSE-KMS (optionally with a KMS key ID) or
  SSE-C, for uploads, copies, moves and new folders, from the web UI and MCP. Set it in
  Admin → Roles or in `config.json` (`sse_type`, `sse_kms_key_id`, `sse_customer_key_env`).
  The s3manager variables map onto the environment roles: `SSE_TYPE=SSE` is SSE-S3,
  `KMS` is SSE-KMS with `SSE_KEY` as the key ID, `SSE-C` uses `SSE_KEY` as the 32-byte key.
- An SSE-C key never lives in `config.json`: a file role reads it from the environment
  variable `ASM_SSE_KEY_<ROLE NAME>` (upper-cased, other characters become `_`); renaming
  the role changes the variable. `SSE_KEY` is for the s3manager environment roles only,
  so an admin can't point a role at an endpoint they control and have ASM send it
  someone else's key. Two SSE-C roles may not map to one variable (`a-b` and `a_b`), and
  an SSE-C role's name needs a letter A-Z or a digit.
- A file role whose SSE-C key variable is set is operator-managed: the web API can't create
  it, and only its description, buckets and delete permission can change there (422
  otherwise: edit `config.json` and restart). Deleting it from the web stays possible.
  The Roles page marks it "key from environment" and locks its connection fields. Choosing
  SSE-C before the variable exists saves; the role refuses requests until the key is set
  and ASM restarts.
- Startup logs one line per SSE-C role with its type, key variable and endpoint host; check
  that endpoint before setting the role's key variable. Editing the description, buckets or
  delete switch of an operator-managed role sends its connection settings back unchanged,
  and saves no longer drop a stored `region` of default and assume-role roles.
- A missing SSE-C key never stops ASM: startup logs one WARNING naming the role and the
  variable, and that role alone refuses its S3 requests (`SSE_TYPE=SSE-C` without `SSE_KEY`
  included).
- The KMS key ID stays in the export but never appears in `GET /api/config`, the logs or
  error texts: S3 error messages lose the role's key ID and any KMS ARN before they reach
  an HTTP answer, an MCP error or a log line. The Roles form can switch a stored key ID back
  to the bucket's default key.
- Serving under a path prefix: `BASE_PATH=/teamx` (or s3manager's `ROOT_URL=teamx`)
  serves the web UI, API, `/mcp`, `/health`, `/metrics` and the OIDC callback under
  `/teamx`, whether or not the reverse proxy strips the prefix. One image works under
  any prefix; open ASM through the proxy.

### Changed

- `SSE_TYPE` no longer stops startup; it maps onto the environment roles as above.
  Startup refuses, with one CRITICAL line naming the role and variable and exit code 1,
  unsafe or malformed setups: an SSE-C key that is not exactly 32 bytes, two SSE-C roles on
  one variable, invalid values, SSE-C over plain HTTP and SSE-C with certificate checks off (`verify_ssl: false`,
  `S3_<n>_SKIP_SSL_VERIFICATION=true`): the key travels with every request. Trust a
  self-signed endpoint with `AWS_CA_BUNDLE`, which ASM now honours whenever checks are on.
- Temporary links are refused for SSE-C roles (409 `PRESIGN_UNAVAILABLE`, MCP error of the
  same code): a link can't carry the customer key. Copy URL is disabled with the reason in
  the UI; download, preview and grid thumbnails go through ASM.
- `ROOT_URL` no longer stops startup: while s3manager compatibility is active it sets
  the path prefix. An invalid prefix, or `BASE_PATH` and `ROOT_URL` that disagree, stop
  startup naming the variable.
- `PUBLIC_URL` may include the path prefix, and must when one is set and SSO is on
  (register `https://host/teamx/api/auth/oidc/callback` at the IdP).
- With a path prefix, cookie names gain a suffix so two instances on one host name keep
  separate sessions; without one, cookie names are unchanged.

## [1.4.0] - 2026-12-12

### Added

- Added a MkDocs Material site with Docker setup instructions, storage and
  access guides, MCP security guidance, migration steps and tool comparisons.
- s3manager-compatible configuration: the S3 accounts configured for cloudlena/s3manager
  through environment variables (`S3_1_NAME`, `ENDPOINT`, `ACCESS_KEY_ID`, …) appear as
  read-only roles, so its compose file works after changing the image. Unsupported
  options and unknown `S3_<n>_*` variables (including a per-instance `BUCKET_NAME`)
  are named at startup; `SSE_TYPE` and `ROOT_URL` stop startup with exit code 1 before
  the server starts. Turn it off with `S3MANAGER_COMPAT=off`. Guide: "From s3manager
  to ASM in 2 minutes".
- A Documentation link on the sign-in page and in the user menu.
- When `JWT_SECRET_KEY` is unset, ASM generates a signing key once into
  `<DATA_DIR>/jwt_secret` (mode 0600) and logs a warning naming the file instead of
  refusing to start. An explicit `JWT_SECRET_KEY` always wins.
- The sign-in page explains why sign-in won't stick when it is opened over plain HTTP
  (not localhost) while `COOKIE_SECURE` is on.

### Security

- With s3manager compatibility active, ASM refuses to start while the `admin` password
  is the built-in default (s3manager had no sign-in); the error names the
  `ADMIN_PASSWORD` line to add, or `ADMIN_PASSWORD_FORCE` when the password was last
  set in the web UI and `ADMIN_PASSWORD` is therefore not applied.
- `JWT_SECRET_KEY` values shipped as placeholders in the templates
  (`change-me-to-a-long-random-secret`, `PASTE_GENERATED_KEY_HERE`) are refused like
  the old documented one. Without `DATA_DIR`, an unreadable `config.json` stops startup
  instead of generating the signing key in another directory.
- MCP tools now apply the same key and folder rules as the web API. `upload_file`,
  `read_file`, `get_object_metadata`, `presigned_url`, `copy_object`, `delete_file`,
  `list_files` and `bucket_summary` refuse a leading `/`, a `..` path segment and
  control characters (`INVALID_PATH`) and keys over 1024 UTF-8 bytes (`KEY_TOO_LONG`);
  surrounding whitespace is trimmed. `list_files("/")` and `bucket_summary("/")` are
  refused with a message pointing at `""` for the bucket root.
  `delete_file` with an empty path now fails with `ROOT_PATH` instead of reaching
  storage, and `delete_file("/")` is refused instead of deleting keys under `/`.
- MCP object tools (`read_file`, `get_object_metadata`, `presigned_url`,
  `upload_file`, `copy_object` source and destination) refuse a key ending in `/`
  with `INVALID_PATH` instead of stripping it, so
  `copy_object(source_path="folder/", delete_source=True)` can no longer move and
  delete an object named `folder`.
- A delete path is a recursive folder delete only when its very last character is
  `/` (web and MCP): `"a/ "` or `"logs/\n"` now deletes the single key `a` / `logs`
  instead of the whole folder.
- MCP `presigned_url` uses the web's lifetime settings: the `PRESIGNED_URL_*`
  environment fallback, the 7-day ceiling (a hand-edited larger max no longer
  produces longer links) and the configured default when `expires_in` is omitted
  (was always 3600). Out-of-range values are still clamped. A configured default
  below the 60-second floor is raised to 60 s on the web and in MCP.

### Changed

- A `default`-type role now honours its `region` field.
- Configuration export no longer includes roles set by environment variables.
- `..` is refused only as a whole path segment on every route, so names such as
  `a..b.txt` can be uploaded, listed, downloaded, linked, deleted, chosen as a new
  name when moving, used as a move destination and created as folders (the web UI
  accepts them too). Web keys over 1024 UTF-8 bytes are refused with
  "Invalid path: key is longer than 1024 bytes". Reloading or deep-linking a folder
  such as `report..dir` in the web UI no longer fails with 400.
- MCP tool descriptions for every path parameter state the path rules: trimming,
  refused leading `/` and `..` segments, the 1024-byte limit, the trailing-slash
  rule of each tool and `""` as the bucket root.
- The MCP `upload_file` description now names the `max_file_size` limit it enforces
  (`FILE_TOO_LARGE`); `presigned_url.expires_in` is optional (server default).

- Internal: S3 key, folder-prefix and search-prefix rules and the upload-size and
  presigned-link lifetime checks now live in one Storage package used by the web API,
  the MCP server and move jobs; the MCP read cap moved to Access. No change in
  behaviour, responses or MCP tool schemas.

## [1.3.3] - 2026-12-10

### Fixed

- An invalid `config.json` now answers 503 with the reason on every web route,
  including bucket listing, upload, download, presigned links, moves and job
  status, and on every `/mcp` request; an MCP tool that reads it fails with
  `CONFIG_INVALID` and the same reason. Before, some routes answered 400 or a
  generic 500.
- A client secret rotated only at the identity provider no longer shows
  «Your identity provider is unavailable»: the sign-in page now says single
  sign-on is misconfigured, and the log names `OIDC_CLIENT_SECRET` /
  `OIDC_CLIENT_SECRET_FILE` (category `client_rejected`).
- `reset_admin_password` on native Windows no longer treats `< NUL` as a
  terminal; without a console it refuses to prompt and asks for `--yes` and a
  password argument instead.

## [1.3.2] - 2026-12-09

### Added

- Single sign-on through any OpenID Connect provider (authorization code with
  PKCE S256). Set `PUBLIC_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID` and a client
  secret (env or `OIDC_CLIENT_SECRET_FILE`) to show a «Sign in with …» button on
  the sign-in page. Every login state is single-use, recorded in the database
  before the code is exchanged.
- Accounts are created on the first SSO login, keyed by issuer and subject;
  an SSO login never links to an existing local account by name or email.
- Roles come from ID-token claims through `auth.oidc.role_mapping`: exact,
  case-sensitive values (`/team/sub` and `data-team` are both literal), `sync`
  (default, re-applied at every login) or `initial` (applied once at creation).
  A login that matches no rule is refused.
- `auth.local_login` / `LOCAL_LOGIN`: `all` (default), `admins` or `off`.
- `reset_admin_password --enable USER` and `--local USER` recover access from
  the console without the identity provider.
- The admin settings show the SSO configuration read-only; secrets are never
  returned or saved.

### Changed

- Access managed by `sync` mapping, including MCP tokens, expires seven days
  after the account's last successful SSO login; signing in again renews it.
- SSO accounts have no local password: password change and reset are refused,
  and the `ADMIN_PASSWORD` sync skips them.
- Signing in as another account in one browser replaces the session in every
  open tab.
- Sign-in metrics carry `method="local"` or `method="oidc"`.
- **Breaking:** with Secure cookies (`COOKIE_SECURE=true`, the default) the
  session cookie is now `__Host-access_token` and the SSO login cookies carry
  the `__Host-` prefix too, so a sibling subdomain cannot plant them. The old
  `access_token` cookie is not accepted: everyone signs in once after upgrading.
  Plain-HTTP setups (`COOKIE_SECURE=false`) keep the old names, since browsers
  refuse `__Host-` cookies without Secure, and log a startup warning.

### Security

- Outbound calls to the identity provider refuse redirects, private and
  loopback addresses (unless listed exactly in `OIDC_ALLOWED_PRIVATE_ORIGINS`),
  oversized responses and unverified TLS. Authorization codes, state and tokens
  are redacted from logs, including bearer tokens, MCP tokens and JWTs.
- A dual-stack or multi-address identity provider is reached through every
  validated address in resolver order, not only the first one.
- Rotating the client secret file takes effect at the next login without a
  restart; an unreadable secret blocks SSO only, never local sign-in.
- Plain `http://` identity provider origins must be listed in
  `OIDC_ALLOWED_PRIVATE_ORIGINS`; `OIDC_ALLOW_INSECURE_HTTP` logs a warning.
- Mapping rules may only name claims the identity provider controls: `sub`,
  `email`, `hd`, `groups`, `roles`, `realm_access.roles`,
  `resource_access.<client>.roles`, or the claim named in
  `auth.oidc.groups_claim` (for a custom group claim such as `cognito:groups`).
  Any other claim, such as `preferred_username`, `name` or a custom attribute
  the user may be able to edit, is refused when the configuration is loaded or
  saved, and the error names the rule (zero-based index) and the claim.
  `groups_claim` cannot name a user-editable profile claim (`name`,
  `preferred_username`, `email`, `upn` and so on). Rules on `email` and `hd`
  need `email_verified: true`.
- SSO account names never become `.`, `..` or `admin` (they get `sso-user` or a
  `-sso` suffix), and new SSO sign-ins pause while 10,000 are pending.
- Editing `config.json` on disk now applies deletions on reload exactly as on
  restart. While the file is invalid it is not applied, and sign-in and other
  requests that read it are refused until it is fixed.

### Upgrade notes

- **Breaking change: on HTTPS everyone signs in once after upgrading.** With
  `COOKIE_SECURE=true` (the default) the session cookie is renamed to
  `__Host-access_token` and the old `access_token` cookie is no longer
  accepted, so every existing web session ends at the upgrade, whether or not
  SSO is configured. MCP tokens keep working. Plain-HTTP setups
  (`COOKIE_SECURE=false`) keep the old cookie name.
- Apart from that, nothing changes until `OIDC_ISSUER` is set. Signing out of
  ASM does not sign you out of the identity provider.

## [1.3.1] - 2026-11-13

### Added

- Admins can disable and re-enable an account. A disabled account cannot sign in
  and its web sessions and MCP tokens stop working at once; re-enabling brings
  back its unrevoked MCP tokens but not its old web sessions.

### Changed

- Everyone signs in once after upgrading: sessions now carry the account's
  generation and session version, and older cookies are refused.
- Every password change (own, admin reset, `reset_admin_password`, the
  `ADMIN_PASSWORD` startup sync) ends the account's other web sessions.
- An account deleted and re-created under the same name never inherits the old
  account's sessions, MCP tokens or running moves, even with the same id.
- Signing in to a disabled account answers exactly like a wrong password.
- An invalid `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` (not a whole number from 1 to 10080) stops startup with the reason. Before, the server started and every
  sign-in failed with a 500. An empty value means the default 180.

### Upgrade notes

- The database migration `c131a001` cannot be undone by going back to the
  previous image: the old image does not start on the new schema. Back up the
  SQLite database first (online backup API or with the app stopped). To roll
  back, restore that backup; changes made after the upgrade are lost.

### Fixed

- When a session expires or is ended on the server, the next action opens the
  sign-in screen with a "Session ended" notice. Before, every panel showed
  "Not authenticated" and the user stayed on the page.
- Plain copies stop if storage settings change or access is revoked during a retry, preventing writes to a different storage target.

- Deleting, moving and cleaning up partial moves now check the current
  permissions right before every request to S3, including requests the S3
  library retries on its own. The check reads the current user from the
  database and the current configuration: role grant, bucket list and delete
  permission. A user who was removed, demoted or re-created under the same name
  can no longer finish a delete that was already running.
- A background move stops with `ROLE_CHANGED` when an admin changes the role's
  storage target (endpoint, region, account, access key) while it runs. Before,
  its remaining copies and deletes could go to another storage with a bucket of
  the same name.
- A folder delete in which S3 refuses some objects no longer reports full
  success. Only the objects actually deleted are counted. The web UI gets a 502
  and MCP `delete_file` gets `PARTIAL_DELETE`, each with the number deleted and
  the number left.

## [1.3.0] - 2026-11-12

### Added

- A role can forbid deleting files: set **Allow deleting files** off in
  **Admin → Roles** (or `"allow_delete": false` in `config.json`). Deleting a
  file or folder, moving (which deletes the source), and cleaning up a partial
  move are then refused for everyone using that role, including admins, in
  the web UI, over MCP and in background moves. Buttons for these actions are
  greyed out with the reason. A role without the field allows deletion as
  before; the instance-wide `DISABLE_DELETION` still wins. Uploading or copying
  over an existing file is not blocked.
- A deletion permission revoked while a large folder delete or move is running
  stops it before the next batch; the response says how much was already done.
- The roles table marks roles that forbid deletion with a **no delete** badge.

### Changed

- MCP `copy_object` with `delete_source=true` no longer deletes a source that
  changed after it was copied. It copies exactly the state it read, checks the
  source again before deleting, and deletes only if it is unchanged; otherwise
  the copy stays and the result is `copied: true`, `moved: false`,
  `source_kept_reason: "SOURCE_CHANGED"`. On buckets with versioning enabled
  the move leaves a delete marker instead of removing a version, so every
  version is kept. Two narrow races with other S3 clients remain and are
  accepted (see Upgrade notes and `docs/mcp-setup.md`).
- Once that copy has succeeded, no later failure hides it: a lost permission,
  an S3 403 or any other error before the source is deleted returns
  `copied: true`, `moved: false` with the reason (`S3_ACCESS_DENIED`,
  `SOURCE_DELETE_FAILED`, `BUCKET_NOT_ALLOWED`, …) instead of a bare error.
- When **Remove partial copies** stops because deleting is no longer allowed,
  the move details say how many copies remain and why, instead of counting
  only the one that failed.
- Access checks (role grants, bucket lists, write and delete gates) now live
  in one place shared by the web UI, MCP and background moves, so they cannot
  drift apart again.
- Saving a role without the `allow_delete` field keeps its stored value; a
  value other than `true` or `false` is rejected.
- README: an Alternatives section comparing ASM with other S3 web UIs, and
  corrected feature claims.

### Upgrade notes

- No action is needed: existing roles have no `allow_delete` field and keep
  allowing deletion.
- A hand-edited `config.json` with `allow_delete` set to anything other than
  `true` (for example the string `"false"` or `null`) now forbids deletion for
  that role.
- MCP clients that use `copy_object(delete_source=true)` should check `moved`
  and `source_kept_reason`, not only `ok`.
- No new IAM permission is required. On versioned buckets (versioning enabled
  or suspended), MCP `copy_object(delete_source=true)` first copies the exact
  source version, which needs `s3:GetObjectVersion`. Without it the move
  retries once with an unpinned copy guarded by the source ETag and deletes
  the source only if S3 reports the same version was copied. Granting
  `s3:GetObjectVersion` (now in the README IAM example) gives the stricter
  pinned copy. Web moves and plain copies never pin a version.
- For full protection of MCP moves against other S3 clients, set bucket
  versioning to **Enabled**. **Suspended** versioning behaves like an
  unversioned bucket. On unversioned and suspended buckets two races remain,
  both limited to writes from clients other than this ASM instance:
  - a write in the instant between the final check and the delete is lost on
    backends that ignore `If-Match` on DELETE (MinIO does);
  - a rewrite that keeps the same bytes but changes only metadata (content
    type, user metadata) is not detected; the destination may keep the
    rewritten metadata, or the rewrite may be lost.

## [1.2.2] - 2026-11-11

### Changed

- The container image is about half the size: roughly 59 MB compressed
  instead of 112 MB. It no longer duplicates the Python environment in a second
  layer and ships AWS service definitions only for S3, STS and SSO. It also
  leaves out unused server extras, the `cryptography` package (sign-in tokens
  use HMAC only) and the frontend source maps.
- Application code in the image is owned by root and read-only for the app
  user; only `/app/data` is writable.

### Fixed

- A plain `docker run -v …:/app/data`, as shown in the Quick Start, now keeps
  the database and configuration on the volume. Before, without `DATA_DIR` the
  app wrote them inside the container, and they were lost when the container
  was recreated. The image sets `S3_FILE_MANAGER_CONFIG=/app/data/config.json`
  and, when neither `DATA_DIR` nor config `data_dir` is set, the data directory
  now follows the config file's location. Compose files and setups that set
  `DATA_DIR` or `data_dir` are unaffected.
- A `config.json` placed at the old default location inside the application
  package is still read if nothing exists at `S3_FILE_MANAGER_CONFIG`, with a
  startup warning naming both paths. Move it to `/app/data/config.json`.

### Upgrade notes

- If you ran the image as in the old Quick Start (`-v …:/app/data` without
  `DATA_DIR`), your users, tokens and settings were never on the volume and
  were already lost on every container recreate. After this upgrade ASM starts
  with a fresh database on the volume: log in as `admin` with
  `ADMIN_PASSWORD` and set things up again; from now on they persist.
- The volume at `/app/data` must be writable by uid 1001. Named volumes created
  by earlier images already are (Docker copies the image's ownership into a new
  named volume). Host bind mounts need `chown 1001:1001` as before.
- If `S3_FILE_MANAGER_CONFIG` points into a read-only directory (a ConfigMap)
  and neither `DATA_DIR` nor `data_dir` is set, the database goes to
  `/app/data` with a warning. Set `DATA_DIR` to a persistent volume.
- AWS service definitions are limited to S3, STS, SSO and SSO OIDC. Static
  keys, profiles, SSO profiles, `assume_role`, web identity, instance and
  container credentials all keep working.

## [1.2.1] - 2026-11-11

### Fixed

- Roles removed from the configuration no longer show up for users who were
  granted them, and can no longer be used from the web UI or MCP — including
  when `config.json` is edited by hand or replaced by a read-only ConfigMap.
- Deleting a role in **Admin → Roles** also removes it from every user, so
  creating a new role with the same name later does not silently give it to
  the people who had the old one. Already issued presigned links stay valid
  until they expire.
- MCP tokens can no longer delete files (`delete_file`, `copy_object` with
  `delete_source`) when deletion is disabled only through the
  `DISABLE_DELETION` environment variable. The web UI, moves and MCP now share
  one check: deletion is off if either the variable or the `disable_deletion`
  setting is on.
- Releases no longer fail when the version tag is pushed before the `main`
  image has finished building; the release job waits for it.

### Changed

- Creating or editing a user with a role that does not exist is rejected with
  a message naming the role.
- New role names may not contain commas or leading/trailing spaces, and must be
  unique.
- **Admin → Users** marks grants to roles that no longer exist; saving the user
  drops them. At startup ASM logs a warning listing such grants.

### Added

- The container image carries the `io.modelcontextprotocol.server.name` label
  needed to list ASM in the official MCP Registry.

## [1.2.0] - 2026-10-29

### Added

- Folder operations in the file browser: **New folder**, **Move to…** for files
  and folders (with an optional new name for a single item), moving several
  selected items at once, and drag-and-drop onto a folder or a breadcrumb.
- Object storage has no native rename or move, so a move — including a name
  change — copies every object to the new location and then deletes the
  originals. Before each move ASM shows how many objects and bytes it will
  copy; progress and results appear in one panel, and partial copies left by a
  failed copy can be removed from the details view.
- `MOVE_MAX_OBJECTS` (default `50000`) limits how many objects one move may
  touch; use the AWS CLI for larger folders.

### Changed

- While a move is running, uploads, deletes and MCP writes into the affected
  paths are refused with a clear "a move is in progress" error instead of
  racing the move.

## [1.1.7] - 2026-10-29

### Security

- `role` is now required on bucket endpoints; requests without a valid role are rejected.

### Changed

- Development and CI pin Python 3.13 via `.python-version` (the Docker image already used 3.13).
- The MinIO end-to-end fixture now uses the Chainguard `minio` and `minio-client` images, pinned by
  digest; the upstream `minio/minio` and `minio/mc` images are no longer published on Docker Hub.

## [1.1.6] - 2026-07-31

### Changed

- Access log now suppresses successful health-check and monitoring noise.
  `uvicorn.access` no longer logs requests to `/`, `/health`, and `/metrics`
  that return a status below 400, so uptime-monitor polling and Prometheus
  scrapes stop drowning out real activity. Configurable via the new
  `ACCESS_LOG_EXCLUDE_PATHS` env var (comma-separated; default
  `/,/health,/metrics`; empty value disables filtering). Errors (status >= 400)
  are always logged, and non-excluded traffic is untouched.

## [1.1.5] - 2026-07-30

### Fixed

- **`assume_role` uploads crashed with `AttributeError: 'S3' object has no
attribute 'upload_fileobj'`.** The streaming upload path calls
  `client.upload_fileobj()`, a transfer method boto3 injects onto its S3
  client. Every role type built a boto3 client except the `assume_role` +
  refreshable-credentials path, which used `botocore_session.create_client()`
  and returned a bare botocore client lacking that method — so every upload
  through an assume_role role failed (regression introduced with streaming
  uploads). The client is now built via `boto3.Session(botocore_session=...)`,
  which carries boto3's transfer methods while preserving the auto-refreshing
  credentials. Download and copy were unaffected.

### Changed

- Grafana dashboard (`docs/grafana-dashboard.json`) legends now sort by their
  most meaningful column (Total / Max / Mean / Last) instead of alphabetically,
  so a height-clipped legend shows the top contributors first.

## [1.1.4] - 2026-07-15

### Fixed

- **Hardened `users.update_user()`'s password provenance stamping against a future
  refactor.** It used to stamp `password_set_via` on the mere presence of a
  `password_hash` keyword argument, regardless of whether the value actually
  changed — unlike `save_users()`, which only stamps on a real hash change. No
  current caller was affected (every one only passes `password_hash` when it
  genuinely changes), but a natural future rewrite of the admin user-update route
  as `update_user(username, **user_dict)` — where `user_dict` round-trips through
  the same load/save helpers and therefore always carries the (possibly
  unchanged) hash — would have silently reclassified an environment-governed
  admin password as UI-set on every no-op edit, permanently disabling
  `ADMIN_PASSWORD` rotation for that admin. `update_user()` now mirrors
  `save_users()`'s hash-value comparison (stamping only when the stored hash actually
  changes, not merely when a `password_hash` is present).
- **Hardened two module-global caches (S3 clients, config) against the
  concurrent access a recent change (moving every boto3 call onto a worker
  thread) exposed them to.** Both were previously safe only because a
  single-threaded event loop serialized access to them; that assumption no
  longer holds with up to ~40 concurrent worker threads.
  - The S3 client cache's check-build-store sequence is now guarded by a
    lock with double-checked locking (same shape as the existing DB engine
    lock), so concurrent cache misses for the same role can no longer race
    each other's writes. Client construction was also moved off boto3's
    module-level `boto3.client(...)` helper — documented by boto3 as
    sharing a single, non-thread-safe session process-wide — onto an
    explicit `boto3.Session()` per build, so concurrent builds for
    different roles no longer share mutable session state either.
  - The config cache's reload path used to rebind the module-level cache to
    the raw, just-loaded JSON _before_ running the migration step that adds
    missing keys, leaving a window where a concurrent reader could observe
    an unmigrated config and silently fall back to defaults for whatever
    keys the migration would have added. The reload now fully loads and
    migrates the config into a local variable first, and only publishes it
    with a single atomic rebind once it is complete.
  - Closed a follow-up gap in the S3 client cache read path: both the
    lock-free fast path and the in-lock double-check checked `if cache_key
in _s3_clients_cache` before indexing into it — two separate,
    non-atomic dict operations. A concurrent `invalidate_s3_client` /
    `clear_s3_clients_cache` (neither of which took a lock) could remove
    the entry in between, raising an uncaught `KeyError` under real
    worker-thread concurrency. Both read sites now use a single atomic
    `dict.get()`, and the two mutators now also take the cache lock.
- **Alembic migrations could silently wipe `user_roles`, `bans`, and `api_tokens` on any migration that recreates the `users` table.** `migrations/env.py` ran with SQLite foreign key enforcement on and `render_as_batch=True`, which implements unsupported ALTERs (like `drop_column`) by recreating the whole table — create new, copy rows, `DROP TABLE users`, rename. With FK enforcement on, that `DROP TABLE` fired every `ON DELETE CASCADE` pointing at `users`, deleting all role assignments, bans, and API tokens even though the users themselves survived (they'd already been copied). This was reachable via the documented `alembic downgrade -1` rollback and via any forward migration that drops a `users` column. FK enforcement is now explicitly forced off for the duration of a migration run — so a table recreate no longer cascades — and a `PRAGMA foreign_key_check` afterwards turns any migration that genuinely orphaned a row into a loud deploy-time failure rather than silent corruption (it detects, it does not roll back). Runtime FK enforcement (used by the running app, where a real `ON DELETE CASCADE` is wanted) is unaffected.

## [1.1.3] - 2026-07-15

### Changed

- **SQLite now runs in WAL journal mode with a 5-second `busy_timeout`,
  instead of the default DELETE mode with no wait on lock contention.**
  Under DELETE mode a writer transaction blocks every reader for the
  duration of the write, and a connection that hits a locked database fails
  immediately with `database is locked` rather than waiting. This mattered
  little when the app was effectively single-threaded, but a recent change
  moved every boto3 call onto a worker thread, so the app now genuinely runs
  database work from dozens of threads concurrently — sign-ins, ban
  records, and MCP token use all write to SQLite. WAL removes the
  reader/writer contention (readers no longer block on an in-flight
  writer, and vice versa); `synchronous=NORMAL` is enabled alongside it,
  which is safe under WAL (only risks losing the most recent commits on an
  OS/power failure, never corruption). Both pragmas are set on every new
  connection; `journal_mode` is persisted in the database file itself, so
  repeating it per connection is a harmless no-op once it has taken effect.

  WAL relies on real POSIX file locking and mmap support for its `-wal`/`-shm`
  sidecar files, which some network filesystems (NFS, SMB) and Docker
  Desktop bind mounts on Windows/macOS do not reliably provide — on those,
  WAL can silently corrupt the database. A new `SQLITE_JOURNAL_MODE`
  environment variable (default `wal`) lets an operator on such a
  filesystem opt back into the traditional `delete` mode; see
  `.env.example`.

### Fixed

- **One slow S3 request used to freeze the app for every user.** boto3 is
  synchronous, and nearly every `*_for_role` helper — bucket listing, file
  browsing, upload, download, delete, presigned URLs, and all ten MCP tools —
  called it directly from an `async def` handler. That blocks the whole
  event loop for the duration of the call, so while one request was talking
  to S3, every other request (from every other user, including `/health` and
  `/metrics`) had to wait its turn. The worst case was the MCP `bucket_summary`
  tool: it can walk up to `mcp_summary_max_keys` (default 50,000) keys —
  roughly 50 sequential S3 requests — during which the web UI was frozen for
  everyone. Every blocking call site (7 in the web API, 13 across the MCP
  tools; the web upload route was already done) now runs in a worker thread instead, so a slow or unreachable S3
  endpoint only delays the request that's actually waiting on it. Streamed
  downloads were already partially offloaded (Starlette threads each chunk
  read) — only the initial metadata fetch needed the same fix. No behavior,
  arguments, or error responses changed; this is purely about which thread
  the network call runs on.

  The failure mode changes rather than disappearing: enough simultaneous slow
  S3 operations can now exhaust the worker pool and make requests _queue_,
  where before they _froze_. That is a strictly better place to be, but if you
  run this at a scale where it bites, note that raising the thread count alone
  will not help — botocore caps each role's connection pool at 10, so extra
  threads churn connections rather than adding throughput. Raise both together.

- **The MCP `upload_file` tool ignored the operator's `max_file_size` limit and
  held the payload in memory twice.** The web upload route was hardened
  against oversized/unbounded uploads in a previous fix (streaming
  `upload_fileobj`, a body-guard middleware ahead of the route), but the MCP
  path was left behind: an authenticated write-capable MCP token could upload
  a file of any size, and by the time the tool body even started running, the
  base64-encoded payload had already been fully read into a Python string by
  the JSON-RPC transport, plus a second full copy once decoded to bytes — a
  1 GB upload cost roughly 2.3 GB of RAM before a single byte reached S3.
  Fixed in two layers: a new body-guard middleware on `/mcp` now rejects
  oversized requests (413) or a missing `Content-Length` (411) before the
  request body is read off the socket at all — the only point that can
  actually prevent the RAM from being spent — with a ceiling derived from
  `max_file_size` plus the base64 (4/3x) and JSON-RPC envelope overhead, so
  legitimate uploads at the operator's configured limit are still accepted.
  As defense in depth, `upload_file` now also estimates the decoded size from
  the base64 string's length and rejects with `FILE_TOO_LARGE` before calling
  `b64decode`, so the second in-memory copy is never made for an oversized
  request and the calling agent gets an actionable error instead of an opaque
  transport-level rejection.
- **Every authenticated request loaded every user in the database.** On an
  instance with hundreds or thousands of users, each request — web and API
  alike — was noticeably slower than it needed to be, because the
  authentication dependency loaded the _entire_ users table (plus each
  user's roles) just to find the one user who made the request, then
  discarded the rest. The same "load everyone, scan for one" pattern showed
  up on several other request paths: downloading a file, checking role
  access on a bucket/file listing, reading `/api/config`, changing your own
  password, and the login/brute-force-ban paths. All of these now do a
  single targeted lookup by username instead. Admin bulk actions that
  genuinely need every user (creating a user, the one-time legacy
  `default_role` migration) are unaffected. Also removed a dead
  "theme migration" code branch that, had it ever fired, would have
  rewritten every user in the database on a plain profile-fetch request —
  it never fires (the theme field is always present) and is gone now,
  along with the last usage that required loading the whole table just to
  reach it. Four admin write paths (resetting a user's password, editing
  a user's permissions, changing a user's theme, deleting a user) were
  also converted from loading and rewriting the entire users table to a
  single-row write.

  **Behavior change:** on a wiped users table, the authentication
  dependency and the file-download auth path used to silently re-seed
  the default `admin` account from `ADMIN_PASSWORD` and then serve the
  request if the caller happened to hold a still-valid session cookie.
  They now return 401 instead — logging back in re-seeds the admin
  account, which is the more correct behavior, but it is a behavior
  change worth calling out.

- **Deleting a file could silently delete its siblings too — including a
  bucket-wipe from a single MCP call.** `delete_object_for_role` listed S3
  with `Prefix=path` to find the object to delete, and — treating that as a
  prefix match rather than an exact-key lookup — deleted every key the
  listing returned, not just the one requested. Three call sites shared the
  helper, so all three were affected:
  - **Web UI:** deleting `report.pdf` in the file browser also destroyed
    `report.pdf.bak` and `report.pdf.old` — anything whose key merely
    started with the same string as the file you clicked delete on.
  - **MCP `delete_file`:** the tool never called `sanitize_path`, so
    `delete_file(path="")` reached the helper with an empty prefix, which
    matched — and deleted — every key in the bucket. An agent could wipe an
    entire bucket with a single empty-string argument. It now raises
    `FILE_NOT_FOUND` instead.
  - **MCP `copy_object(delete_source=True)`:** moving `notes.txt` to
    `notes.txt.new` within the same bucket prefix-matched the copy's own
    destination and deleted the file the move had just created, alongside
    the intended source.

  A single-key delete now keeps only the listing entry whose key matches the
  requested path exactly; the recursive folder-delete behavior (`path`
  ending in `/`) is unchanged.

  **Behavior change MCP agents will notice:** a repeat `delete_file` call on
  a key that's already gone used to return success (`count: 1`) — real S3's
  `DeleteObject` doesn't error for a missing key, so the old code read that
  as "nothing to do, all good." It now returns `FILE_NOT_FOUND`. An agent
  that retries a `delete_file` call after a timeout will see an error where
  it previously saw quiet success — this is intentional (existence is now
  checked explicitly instead of assumed), but it is a visible change in
  behavior for anything scripting against this tool.

- A second bug was found while fixing the first: the web UI's delete route
  sanitizes `path` before use, and that sanitization unconditionally strips
  every leading/trailing slash — so a folder-delete request (signaled by a
  trailing `/`) could never actually reach the delete helper as a folder
  once the exact-match fix above landed; it would have 404'd instead. The
  route now captures the trailing-slash signal from the raw query value
  before sanitizing, and restores it afterward, so folder deletes keep
  working through the web UI.
- MCP: `list_files` in non-recursive mode returned an **empty list, with no error**,
  if the path had a trailing slash — it built the S3 prefix `some/subdir//`.
  Recursive mode and `bucket_summary` both normalized the path; this branch did
  not. Agents had no way to tell "this folder is empty" from "you passed the path
  in the wrong shape".

### Added

- MCP: every tool parameter now carries a description in its JSON Schema. There
  were **34 parameters across the 10 tools and not one description** — an agent
  saw `"role": {"type": "string"}` and nothing about what a role is or where to
  get one. (FastMCP builds the schema from the signature; it does not read the
  `Args:` blocks in our docstrings, so none of that text ever reached the agent.)
  Each parameter now names the tool that produces valid values, the error you get
  when it is wrong, and the config key that governs any limit.

## [1.1.2] - 2026-07-14

### Fixed

- **The app was log-silent in production.** Since v1.1.1, after the first
  migration on any boot it stopped logging entirely: no sign-in events, no MCP
  audit lines, no security warnings — including the "ADMIN_PASSWORD is still the
  default, change it" one — no uvicorn access log, not even
  `Application startup complete.`. `LOG_FORMAT=json` silently did nothing. Only
  alembic and SQLAlchemy still spoke.

  Migrations run at startup, and `migrations/env.py` calls
  `logging.config.fileConfig()`, whose standard-library default is
  `disable_existing_loggers=True` — so every logger not named in `alembic.ini`
  was disabled for the rest of the process, and root's handler was replaced with
  alembic's (stderr, alembic's format, level `WARNING`).

  Nothing failed, because nothing asserted it. There is now a test that boots the
  loggers, runs the real migration path, and fails if they come back disabled.

- `configure_logging()` cleared every handler on the root logger on each call to
  stay idempotent — evicting handlers it never installed. It now installs a named
  handler and removes only its own.

### Added

- `ADMIN_PASSWORD` is no longer first-boot-only: the app now records who last
  set the admin password (environment, UI, or the reset CLI) and re-applies
  `ADMIN_PASSWORD` on every restart as long as the environment still governs
  it. A password set through the UI, or via the new break-glass CLI, is never
  touched by the environment again.
- New `ADMIN_PASSWORD_FORCE` env var — a one-shot opt-in that overwrites the
  admin password with `ADMIN_PASSWORD` regardless of provenance and hands
  password management back to the environment. Every boot with it set logs a
  warning to remove it.
- New break-glass CLI:
  `docker compose exec app python -m another_s3_manager.reset_admin_password`
  — resets (or recreates) the `admin` user's password from inside the
  container without touching SQLite by hand. Interactive by default (hidden
  prompt, asked twice); `--yes` plus a positional password for non-interactive
  use (`docker compose exec -T ...`, CI). Enforces the same password policy
  as the UI. See the README's "Admin password lifecycle" section.
- Existing databases are upgraded via a new Alembic migration that adds
  `password_set_via` to `users`, backfilling non-admin users as `ui` and
  leaving the admin's provenance to be classified honestly at the next
  startup (see README) — the backfill never assigns `env` on its own.
  **This classification only applies to deployments that were already on
  SQLite.** A deployment upgrading straight from a legacy `users.json` file
  has every imported user, including `admin`, stamped `ui` up front by the
  JSON→SQLite migration — `ADMIN_PASSWORD` will not govern that admin's
  password on its own; use `ADMIN_PASSWORD_FORCE=1` once to hand it back to
  the environment (see README "Upgrading an existing deployment").

## [1.1.1] - 2026-07-13

### Changed

- The interface now says "Sign in" / "Sign out" everywhere instead of "Login" /
  "Logout", and the surrounding copy follows the same vocabulary — the sign-in
  page, the user menu, the bans list, password reset, and the MCP tokens page.
  URLs and API endpoints are unchanged.

### Added

- Sortable file-browser columns (Name / Size / Modified, asc/desc); on huge
  folders a size/date sort loads the whole level first so the order is exact.
  Since that load can be thousands of S3 requests on a very large folder, the
  UI now asks for confirmation before it starts — a header click alone never
  triggers it.
- MCP: new `bucket_summary` tool — an agent asked "what's in this bucket?"
  now gets an honest, compact summary (counts, sizes, per-prefix breakdown,
  extension histogram, largest objects) in ONE call instead of paging through
  thousands of keys. Partial scans are always labeled (`complete`, per-prefix
  `coverage`, `prefix_list_complete`) — numbers are never guessed.
- MCP: the server now orients connecting agents (start with `bucket_summary`;
  the REST API is cookie-authenticated and not usable with MCP Bearer
  tokens), and a truncated recursive `list_files` page carries a hint
  pointing at `bucket_summary`.
- MCP: admins can bound the default and maximum `list_files` page size
  (`mcp_list_page_size` / `mcp_list_max_page_size`) and the summary walk
  (`mcp_summary_max_keys` / `mcp_summary_prefix_scan_pages`) — all four
  editable in Settings → MCP.
- MCP: all ten tools now advertise `readOnlyHint`/`destructiveHint`
  annotations, so an MCP client can auto-approve reads while still gating
  writes (`idempotentHint` is deliberately left unset on every tool — see
  `docs/mcp-setup.md` for why). All three write tools (`upload_file`,
  `copy_object`, `delete_file`) are flagged destructive — none of them
  checks whether something already exists at the destination before
  overwriting it. `presigned_url` is read-only but mints a shareable,
  credential-bearing URL — flagged in `docs/mcp-setup.md` as worth a manual
  look rather than a blanket auto-approve despite the read-only hint.

### Fixed

- MCP: asking for a role that does not exist returned an opaque
  `INTERNAL_ERROR` when the token belonged to an **admin**. Admins bypass the
  role check ("admins have access to all roles"), so an unknown role only
  surfaced later as a config error and was swallowed by the tools' catch-all —
  the agent learned nothing and could not correct itself, and a routine "no such
  role" was counted as a server fault in the metrics. It now returns
  `ROLE_NOT_ALLOWED` naming the roles the token may use, exactly as it already
  did for non-admins.
- MCP: the endpoint now answers on a bare `/mcp` instead of redirecting it to
  `/mcp/` with a 307. MCP clients that don't follow redirects could not connect
  at all, and `/mcp` is both the conventional address and the one the server's
  own instructions hand to agents. Both forms work; existing `/mcp/` configs are
  unaffected.
- The object counter in the file browser header could show a wildly wrong,
  deeply negative number (e.g. `-871665980+ objects`) while "Load all" was
  draining a large folder. The count-up animation restarts on every batch of
  objects that arrives, and a small timing quirk in how animation frames are
  clamped let each restart overshoot slightly; on a big folder those
  overshoots compounded across thousands of restarts into a nonsensical
  value. The counter now animates within a mathematically guaranteed range,
  so it always converges to the correct total.
- MCP: tool errors now actually tell the agent what to do next. FastMCP only
  ever forwards `str(exception)` to the client — the `details` dict a tool
  raised alongside it (e.g. `ROLE_NOT_ALLOWED`'s list of roles the caller MAY
  use, or the `presigned_url` redirect on `BINARY_CONTENT`/`FILE_TOO_LARGE`)
  was silently discarded, so the agent was told "no" and never told what
  "yes" looks like. The useful, already-safe-to-share parts of `details` are
  now folded into the error text itself. `read_file`'s docstring also now
  states upfront (not just inside the error body) when to reach for
  `get_object_metadata` or `presigned_url` instead, and `list_roles`/
  `list_buckets` each got a one-line "call this first" trigger.

## [1.1.0] - 2026-07-11

### Security

- **Critical: unauthenticated upload DoS closed.** `POST /api/buckets/{bucket}/upload`
  used to receive and spool the entire request body to disk _before_
  authentication ran — a single unauthenticated request could fill the
  server's disk. A new upload body-guard middleware now rejects requests
  before the body is read: `401` (no/invalid session), `411 Length Required`
  (missing `Content-Length` — chunked-transfer bypass closed), `413`
  (`Content-Length` above the configured `max_file_size`).

### Fixed

- Web uploads now truly stream. The upload route buffered the whole file in
  memory and then copied it (peak RSS ≈ 2× file size); it now hands the
  spooled body to boto3's managed-multipart `upload_fileobj`, which also
  lifts the previous 5 GB `put_object` ceiling — uploads are bounded only by
  `max_file_size`. Uploads that under-report `Content-Length` are rejected
  with `413` on the true spooled size (defense-in-depth). The MCP
  `upload_file` tool is unchanged (base64 → bytes; its 5 GB ceiling remains
  and stays documented).

### Changed

- **Breaking (metrics):** every application metric is now namespaced under
  `as3m_` (for example `http_requests_total` → `as3m_http_requests_total`), so
  the app no longer collides with other services in a shared Prometheus. Three
  metrics also changed shape: `s3_operations_total`'s uninformative
  `result="ok|error"` label is replaced by `error_code`, which names the actual
  cause (`access_denied`, `throttled`, `credentials_expired`, …); the separate
  `s3_bytes_uploaded_total` / `s3_bytes_downloaded_total` counters are collapsed
  into `as3m_s3_bytes_total{direction}`; and `app_db_query_duration_seconds`
  drops its redundant `app_` prefix. The `/metrics` endpoint is the only
  affected surface — the HTTP API is unchanged. See "Upgrading from v1.0.x" in
  `docs/observability.md` for the full old → new table.

### Added

- Object-level accounting: `as3m_s3_objects_total{operation}` counts objects
  uploaded, deleted, and copied. Unlike the operations counter, deleting a
  folder of 5,000 objects registers 5,000 — not the handful of batched API
  calls it took.
- Visibility into credential handling: `as3m_sts_assume_role_total` and
  `as3m_credentials_refreshed_total` surface `assume_role` and refresh failures,
  which were previously silent until a user reported a broken bucket listing.
- Counters to complement the state gauges, so brute-force and token churn can be
  graphed as rates: `as3m_auth_bans_total`, `as3m_mcp_tokens_issued_total`,
  `as3m_mcp_tokens_revoked_total`.
- Proof that the MCP guards fire: `as3m_mcp_writes_denied_total{reason}` and
  `as3m_mcp_reads_refused_total{reason}`.
- `as3m_presigned_urls_total` and `as3m_presigned_url_ttl_seconds`,
  `as3m_upload_rejected_total{reason}`, `as3m_http_requests_in_flight`,
  `as3m_s3_retries_total`, `as3m_users`, `as3m_roles`,
  `as3m_db_errors_total{operation}`.
- Runtime metrics under their standard names: `process_cpu_seconds_total`,
  `process_resident_memory_bytes`, `process_open_fds`,
  `process_start_time_seconds` (Linux only) and `python_info`.
- A ready-made **Grafana dashboard** (`docs/grafana-dashboard.json`) over the
  whole metric set — Overview, Storage, S3 health, Auth & security, MCP, and
  Runtime rows, each panel described. It imports into any Grafana via a
  datasource variable (no hardwired UID). Plus a one-command local
  Prometheus + Grafana stack (`docker/docker-compose.observability.yml`) that
  scrapes the app and auto-loads the dashboard — see `docs/observability.md`.
- Admin **Settings** fields now show a concise one-line description plus a
  click-to-open info popover (the "i" chip) for the full explanation, instead
  of long inline paragraphs of grey text.

### Fixed

- `mcp_active_tokens` always reported `0`. It was defined, documented and
  exported, but nothing ever wrote to it. It now reports the number of
  non-revoked MCP tokens.
- S3 throttling (`SlowDown`, `RequestLimitExceeded`, HTTP 503) is now classified
  as its own error rather than being lumped in with unknown failures.
- Grafana dashboard count-panel Totals are now exact on fresh / low-volume
  counters: fixed-enum counter series are pre-seeded to `0` at startup, so
  `increase()` has a baseline and counts the very first event instead of
  missing it.
- The bulk-upload failure toast no longer clips the useful part on long
  filenames — the filename ellipsizes to one line (full name on hover) and the
  size/limit reason renders on its own line.
- Large uploads no longer look stuck at 100%. Once the file is fully sent, the
  progress toast shows **"Finalizing on server…"** with an animated bar while
  the server streams the body to S3, instead of a frozen 100%. During that
  phase a single-file upload can be closed safely ("Safe to close — the upload
  will finish on the server"); it completes in the background.

## [1.0.3] - 2026-07-08

### Changed

- The single "Inline preview extensions" setting is split into two independent
  settings, because it controlled two unrelated things: `preview_text_extensions`
  (which text files preview inline in the UI) and `upload_inline_extensions`
  (which uploads get `Content-Disposition: inline` so they open in the browser
  when served via a CDN or presigned link). Existing configs are migrated
  automatically: the preview list is preserved as-is, and the upload-inline list
  keeps every extension that was inline before while gaining sensible defaults
  (pdf + common images) — so PDFs open in the browser out of the box again
  without losing any customization. Settings now shows both fields with clear
  labels.

## [1.0.2] - 2026-07-08

### Added

- MCP server gains three tools: `copy_object` (server-side copy within a role;
  `delete_source=true` moves/renames), `presigned_url` (hand an agent a
  time-limited download link — works for binary files too), and
  `get_object_metadata` (size / last-modified / content-type / etag without
  downloading). Write-tool descriptions now clearly flag their side effects.

### Fixed

- Expired sessions no longer trap the page in a redirect loop between the login
  page and the app (the address bar flickered and nothing was clickable). The
  login page now only bounces to the app on a genuinely valid session.
- The Roles page no longer labels a role with no bucket restriction as "No
  buckets" (which read as broken/empty). It now shows "Any bucket" with a
  tooltip explaining the role lists every bucket its credentials can access.
- The documented minimum IAM policy now includes the required `s3:ListBucket`
  permission (needed for browsing) and explains which action powers each
  feature, including copy/move.

## [1.0.1] - 2026-07-08

### Fixed

- Browsing a folder with a very large number of sub-folders no longer hangs.
  Folders now count toward the load budget and paginate (Load more / Load all
  / lazy scroll) exactly like files, so a level made entirely of sub-folders
  behaves like one made of files. A long "Load all" is now stoppable and
  aborts automatically when you leave the folder.
- `assume_role` roles no longer fail with "You must specify a region" in
  containers without a shared AWS config: the STS client (and the assumed-role
  S3 client) now honor the role's `region` field and the `AWS_REGION` env var.

## [1.0.0] - 2026-07-04

### Added

- **Complete React interface (Mantine)** replacing the vanilla HTML/JS UI:
  collapsible sidebar with a role/bucket tree, file browser with table + grid
  views (image/video thumbnails), drag-and-drop file **and folder** upload,
  preview modal (images, video, PDF, text), shift-click range select, bulk
  selection with a bottom action bar (bulk delete with progress, bulk Copy
  URL), filtering, scroll-to-top, and a dark/light theme that cross-fades via
  the View Transitions API.
- **Huge-folder handling**: client-load pagination with an honest object
  counter ("Load more" / "Load all"), list virtualization (10k+ object folders
  stay responsive), lazy auto-loading on scroll; tune with `MAX_CLIENT_LOAD` /
  `max_client_load`.
- **Server-side prefix search** for truncated folders — a "Search on server"
  affordance runs a starts-with search at the current level via S3
  `ListObjectsV2`.
- **Admin console** at `/admin`: Users (create/edit/delete, reset password,
  self-protection guards), Roles (create wizard with type-specific credential
  fields, edit drawer), Bans (view/unban), Settings (typed form with
  General/Security/MCP tabs, sticky save bar, read-only k8s ConfigMap mode),
  and MCP token administration.
- **MCP server at `/mcp`** for AI agents (Claude Desktop, Cursor, …): per-user
  bearer tokens with the same role/permission model as the web UI, read tools
  with text detection and size caps, self-serve token management at
  `/api-tokens`, admin token issuing on behalf of users, editable token
  metadata without re-issuing. See `docs/mcp-setup.md`.
- **SQLite storage** (SQLAlchemy + Alembic) for users, bans and tokens —
  legacy `users.json` / `bans.json` are migrated automatically on first start
  (originals preserved as `*.migrated.bak`).
- **Configurable password policy** (min length / uppercase / lowercase /
  digits / special), self-service password change, and forced password change
  on first login for admin-created users.
- **Configurable presigned-URL lifetime**: `PRESIGNED_URL_DEFAULT_TTL` /
  `PRESIGNED_URL_MAX_TTL` (7-day SigV4 ceiling), per-link override (right-click
  Copy URL, or the bulk split button), expiry warnings for STS-backed roles.
- **Inline preview extensions** setting — the list of text extensions that
  preview inline is admin-editable (seeded with sensible defaults); images,
  video and PDF always preview.
- **Prometheus metrics** at `/metrics` (optional basic auth via
  `METRICS_PASSWORD`): HTTP, auth, S3 operations, MCP tool calls, DB timings.
- **Structured JSON logging** option (`LOG_FORMAT=json`) for log aggregators.
- Per-user default role, per-user theme persistence, and config export
  ("Download config (JSON)" in Settings).
- Typed S3 error handling — real error causes (permissions, endpoint, missing
  bucket) surface in the UI instead of an empty listing.

### Changed

- **Authentication** moved from a bearer token in the response body to an
  `httpOnly + Secure + SameSite=Strict` cookie with CSRF protection
  (`X-CSRF-Token` from `/api/me`). `COOKIE_SECURE=false` is required when
  running locally over plain HTTP.
- **Brute-force defense** is now a per-username ban (3 failed logins → 1 h
  ban). Admin accounts are exempt to avoid DoS on the predictable `admin`
  name — protect them at the deployment layer (reverse proxy / Cloudflare
  Access). The per-IP `slowapi` rate limiter was removed in favor of that
  model.
- Upgraded the SPA to Mantine 9 / React 19.2. Component default border-radius
  and light-variant colors follow Mantine 9 defaults.
- New environment variables are documented in the README table: `DATA_DIR`,
  `COOKIE_SECURE`, `LOG_FORMAT`, `METRICS_PASSWORD`, `PRESIGNED_URL_*`,
  `MAX_CLIENT_LOAD`.

### Fixed

- Admin edits to roles apply without a container restart — the S3 client and
  boto3 credential caches are flushed on config save, and config changes apply
  live in open browser tabs.
- Revoked MCP token names can be reused when creating a new token.
- Friendlier errors for Cloudflare R2 and other S3-compatible providers that
  reject `ListBuckets` (403 on bucket listing no longer breaks the role).
- Accessibility: color scheme is set before first paint (no black-on-dark
  flash on login), Modal/Drawer close buttons keep their `aria-label`, and the
  password-requirements checklist passes WCAG AA contrast in both schemes.
  An automated axe-core baseline (WCAG 2.1 AA) runs on every covered route in
  CI.

### Removed

- **Breaking:** the legacy vanilla UI is removed; the app now serves the React
  interface at `/`. Old vanilla URLs (`/`, `/login`, `/admin`) keep working —
  `/admin` redirects to `/admin/users`. `/v2/*` URLs no longer exist (no
  redirects — they render the SPA's 404 page). The `ITEMS_PER_PAGE` env var
  and `items_per_page` config key are removed (ignored if present in existing
  `config.json`). The MCP endpoint (`/mcp`) is unchanged.
- The demo mode from v0.1.x is removed.

### Security

- **Breaking (upgrade note):** the container now runs as a non-root user
  (uid 1001); v0.1.x images ran as root. When upgrading an existing
  deployment, the data volume created by v0.1.x contains root-owned files the
  new image cannot write. Do a one-time ownership fix before starting the new
  image:
  `docker run --rm -v <your-data-volume-or-dir>:/app/data alpine chown -R 1001:1001 /app/data`.
  The in-repo `docker-compose.yml` does this automatically via its `init-data`
  sidecar; fresh installs from `docker-compose.example.yml` are unaffected.
  The upgrade path is covered by `scripts/upgrade-smoke.sh` (v0.1.2 → current
  image, same volume and env).

## [0.1.2] - 2026-04-28

### Changed

- Migrated project layout from flat to `src/another_s3_manager/` package
- All imports updated to use fully qualified module paths
- Replaced `docker-build.yml` with standardized `ci.yml` workflow
- Multi-stage Dockerfile with `BUILD_VERSION` arg for version injection
- README rewritten — concise and structured

### Added

- `/health` endpoint exposing app version from `APP_VERSION` env var
- `CLAUDE.md` with project documentation for AI-assisted development
- React + Mantine frontend scaffold (`frontend/`) — no UI rewrite yet
- Ruff and Pyright configuration in `pyproject.toml`

### Fixed

- Docker build now installs the project with static assets included in the wheel (two-stage `uv sync`)

### Removed

- Standalone `pytest.ini` and `.coveragerc` (merged into `pyproject.toml`)
- Outdated `PUBLISHING.md`

## [0.1.1] - 2025-11-23

### Added

- Docker Compose configuration for local development (`docker-compose.yml`) with automatic build and config file mounting
- `auto_inline_extensions` configuration option: automatically set `Content-Disposition: inline` header for specified file extensions when uploading to S3 (e.g., PDF, JPG files can be opened directly in browser)

### Fixed

- Removed excessive console logging from frontend JavaScript, preventing sensitive configuration data from being exposed in browser console
- Fixed credential expiration errors being shown to users - they are now automatically handled with transparent retry
- Display of current DATA_DIR value in admin interface (read-only) to show the actual data directory path being used

## [0.1.0] - 2025-11-11

### Added

- Initial public release
- Multi-account AWS support via role assumption, profiles, and direct credentials
- User authentication with JWT tokens
- Admin panel for user management
- File browsing, upload, download, and deletion
- Dark/light theme support
- Virtual scrolling for large file lists
- Account lockout after failed login attempts
- Granular bucket access control
- Web-based configuration interface
- Support for custom S3-compatible endpoints (e.g., MinIO) via `endpoint_url`, `use_ssl`, `verify_ssl`, and path-style addressing in role configuration

### Security

- Password hashing with bcrypt
- JWT token-based authentication
- CSRF protection
- Login attempt rate limiting

[Unreleased]: https://github.com/kruchenburger/another-s3-manager/compare/v1.8.0...HEAD
[1.8.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.4.2...v1.5.0
[1.4.2]: https://github.com/kruchenburger/another-s3-manager/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.3.3...v1.4.0
[1.3.3]: https://github.com/kruchenburger/another-s3-manager/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/kruchenburger/another-s3-manager/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/kruchenburger/another-s3-manager/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.7...v1.2.0
[1.1.7]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.6...v1.1.7
[1.1.6]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.5...v1.1.6
[1.1.5]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/kruchenburger/another-s3-manager/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/kruchenburger/another-s3-manager/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/kruchenburger/another-s3-manager/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/kruchenburger/another-s3-manager/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/kruchenburger/another-s3-manager/compare/v0.1.2...v1.0.0
[0.1.2]: https://github.com/kruchenburger/another-s3-manager/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/kruchenburger/another-s3-manager/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kruchenburger/another-s3-manager/releases/tag/v0.1.0
