---
title: "MCP client setup and reference for Another S3 Manager"
description: "Connect Claude Code, Claude Desktop, VS Code, ChatGPT, Cursor, Codex or a custom agent to the Another S3 Manager MCP server: sign-in, tokens, tools, read-only modes, limits and errors."
---

# MCP setup guide

Configure AI agents (Claude Code, Claude Desktop, VS Code, ChatGPT, Cursor,
Codex, custom SDK agents) to reach your another-s3-manager instance through
its MCP (Model Context Protocol) server.

There are two ways in:

- [Connect by signing in](#connect-by-signing-in): add the server address,
  sign in in the browser, approve the app. No token. Needs
  [`mcp_oauth.enabled`](mcp.md#sign-in-through-asm-oauth) on the server.
- [Connect with a personal token](#connect-with-a-personal-token): paste an
  `as3m_…` token into the app's config. For CI, scripts and headless agents.

## Concepts

### Tokens

MCP tokens authenticate AI agents the same way session cookies authenticate
the web UI. They grant [the same permissions](mcp.md#start-with-a-read-only-token) (roles, allowed buckets,
admin flags) as the user who created them. They are MCP-only and cannot be
used as Bearer tokens against the regular `/api/*` web endpoints, which
require the cookie + CSRF flow. Each token:

- Has a per-token cap on `read_file` size (`max_read_bytes`, default 1 MB,
  hard ceiling 10 MB)
- Can be marked **read-only** (allows list/read tools, blocks upload/delete)
- Is shown as plaintext only once, at creation. If you lose it, revoke it and
  create a new one.
- Can be revoked at any time without affecting your web sessions.

Per-user limit: 10 active tokens. Revoked tokens don't count toward the limit.

### Read-only knobs

There are two layers:

- Per-token `is_read_only` flag (set when you create the token)
- Server-level `mcp_disable_writes` config (admin-only, kill-switch
  for all writes regardless of per-token settings)

Either being on blocks all write operations. Turning on `mcp_disable_writes` also stops an
upload, copy or delete that is already running, at its next write request to S3.

### Tools

| Tool                                                                                         | Purpose                                                                                                                                   |
| -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `list_roles`                                                                                 | List role names accessible to your token                                                                                                  |
| `list_buckets(role)`                                                                         | List buckets in a given role                                                                                                              |
| `list_files(role, bucket, path)`                                                             | List files at a path in a bucket                                                                                                          |
| `bucket_summary(role, bucket, path="")`                                                      | One-call compact digest: counts, sizes, per-prefix breakdown, extension histogram, top-10 largest. Use FIRST for "what's in this bucket?" |
| `get_object_metadata(role, bucket, path)`                                                    | Size, last-modified, content-type, etag — no download                                                                                     |
| `read_file(role, bucket, path, force_text=false)`                                            | Read a text file                                                                                                                          |
| `presigned_url(role, bucket, path, expires_in=None)`                                         | Time-limited download URL (works for binary too); without `expires_in` it uses the server's default lifetime                              |
| `upload_file(role, bucket, path, content_base64)`                                            | Upload (write tool)                                                                                                                       |
| `copy_object(role, source_bucket, source_path, dest_bucket, dest_path, delete_source=false)` | Server-side copy within a role; `delete_source=true` moves/renames (write tool)                                                           |
| `delete_file(role, bucket, path)`                                                            | Delete (write tool)                                                                                                                       |

`list_files` is bounded in both modes by `mcp_list_page_size` /
`mcp_list_max_page_size`. A listing longer than the effective cap is cut,
with `is_truncated: true` and a `hint` added to the response. In recursive
mode, page through with `next_continuation_token`. In non-recursive mode
there is no continuation token (S3's delimiter listing doesn't offer one at
the granularity this tool needs). The hint points at `bucket_summary`
or `list_files(..., recursive=True)` to see the rest.

### Path rules

Since 1.3.4 every MCP tool applies the same path rules as the web UI:

- A leading `/` is refused, and so is `..` as a whole path segment
  (`a/../b`). Two dots inside a name are fine: `a..b.txt` is an ordinary key.
  Control characters are refused too. The error is `INVALID_PATH`.
- A key longer than 1024 UTF-8 bytes is refused with `KEY_TOO_LONG`.
- Surrounding whitespace is trimmed.
- The bucket root is the empty string. `list_files(role, bucket, "")` lists
  the root. `"/"` in `list_files` or `bucket_summary` is refused with
  `INVALID_PATH` and a hint to pass `""`.
- Tools that take an object key (`read_file`, `get_object_metadata`,
  `copy_object` source and destination, `presigned_url`, `upload_file`) refuse
  a path that ends in `/` with `INVALID_PATH`: such a path names a folder, not
  an object. The message points to `list_files` and `delete_file`.
- `delete_file` is the exception: a trailing `/` deletes that folder
  recursively. The `/` must be the very last character: `"a/ "` deletes the
  single key `a`. An empty or root path is refused with `ROOT_PATH`.

`presigned_url` uses the server's `presigned_url_default_ttl` when `expires_in`
is omitted. That default and any requested value outside the allowed range are
clamped, not rejected: the minimum is 60 seconds and the maximum is
`presigned_url_max_ttl`, at most 7 days.

### Partial results in `bucket_summary`

When the bucket (or the scanned prefix) is larger than
`mcp_summary_max_keys`, `bucket_summary` says so in the response and never
reports a partial count as a total:

| Field                  | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `complete`             | `false` once the walk hits `mcp_summary_max_keys`. When `false`, `total_objects`/`total_bytes` are `null` — they are NEVER reported as a guess.                                                                                                                                                                                                                                                                            |
| `note`                 | Present (non-null) only when `complete` is `false`. Plain-language warning that `root_objects`, `extensions`, `largest_objects`, and `oldest_modified`/`newest_modified` were computed from the scanned range only and can under-report — S3 returns keys lexicographically, so a single oversized prefix can hide a loose root object, or the bucket's actual largest file, if either sorts after where the scan stopped. |
| per-prefix `coverage`  | `"complete"` (every object under that prefix was scanned), `"partial"` (the scan stopped partway through it), or `"not_scanned"` (the scan never reached it) — the only per-prefix numbers safe to trust as exact are `"complete"` ones.                                                                                                                                                                                   |
| `prefix_list_complete` | Whether Step 1 (the cheap `Delimiter="/"` enumeration of _which_ prefixes exist) finished within its own `mcp_summary_prefix_scan_pages` budget. Can be `false` even when `prefixes_truncated` is also relevant — they answer different questions.                                                                                                                                                                         |
| `prefixes_truncated`   | Whether more than the top-20 rendered prefixes exist (`prefix_count` says how many). Independent of `prefix_list_complete` — all prefixes can be known (`prefix_list_complete: true`) while only the top 20 are shown (`prefixes_truncated: true`).                                                                                                                                                                        |

Rule of thumb for an agent: if `complete` is `false`, treat every number
outside `total_objects`/`total_bytes` (null) and `"complete"`-coverage
prefixes as a lower bound. Read `note` for specifics, then
narrow with `path` or ask an admin to raise `mcp_summary_max_keys`.

`read_file` returns text content. Binary files error with `BINARY_CONTENT`
unless `force_text=true` is passed (in which case undecoded bytes become
`�` replacement chars). For binary files, prefer `presigned_url`, which hands
out a download link.

Write tools (`upload_file`, `copy_object`, `delete_file`) are blocked for
read-only tokens and when `mcp_disable_writes` is set; `delete_file` and
`copy_object` with `delete_source=true` are also blocked when
`disable_deletion` is set or the role has `allow_delete: false` (absent means
allowed). The role restriction also binds administrators. It does not prevent
uploading or copying over an existing key. A move rechecks deletion permission
after copying: if permission was revoked, the copy stays and the response says
`Copied, source kept`, with `moved: false` and `source_kept_reason`. `copy_object` copies within one role's credentials
only (both buckets must be in the role's allowed_buckets). Cross-role and
cross-provider copy is not supported.
Every tool returns `ROLE_CHANGED` when the role's storage settings change while it
runs, and `list_buckets` also when the role's allowed buckets do: call the tool
again. Access is checked before each request to S3, so a
withdrawn permission ends a running tool at its next request.

A single-object move reserves both paths throughout copying and deletion, reads
its source ETag and VersionId, and copies that exact state with
`CopySourceIfMatch`. It rechecks the current source before deletion. If the
source changed or disappeared, the result is `copied: true`, `moved: false`,
`source_kept_reason: "SOURCE_CHANGED"`, with the message
`Copied, source changed after the copy — source kept`. A copy precondition
failure instead returns `ok: false`, `copied: false`, `moved: false` and
`SOURCE_CHANGED`; nothing is deleted. Always inspect `copied` as well as the
reason.

On versioned buckets the copy is pinned to the source `VersionId`, which needs
`s3:GetObjectVersion`. Without that permission each copy attempt falls back to
one copy without the version: `CopySourceIfMatch` still ensures the copied
bytes are the ones read, the source is deleted only if the copy reports the same
`CopySourceVersionId` that was read (otherwise `SOURCE_CHANGED`, source kept),
and the final HEAD still compares the VersionId before deleting.

Once the copy has succeeded, a later failure never hides it: an S3 403 returns
`copied: true`, `moved: false`, `S3_ACCESS_DENIED`; any other failure before the
source is confirmed deleted (5xx, network, credentials) returns
`SOURCE_DELETE_FAILED`: check the source, it may still exist.

For versioned sources the copy is pinned to the source's `VersionId`, but
deletion never names a version: with versioning enabled it creates a delete
marker, so the key disappears without exposing a previous version and all
versions are retained (an external write after the final HEAD is hidden by the
marker but stays available by its `VersionId`).

Every guarded delete carries `If-Match` with the copied ETag; a failed
precondition or a missing source during that DELETE returns `copied: true`,
`moved: false`, `SOURCE_CHANGED`. The final HEAD compares ETag, VersionId,
LastModified, ContentLength, ContentType and user Metadata, and the delete
permission is checked again right after that comparison.

Remaining window (accepted, best-effort): writes handled by this ASM process
share the reservation, but external clients and other replicas are not
coordinated. Between the final HEAD and the DELETE:

- on a backend that ignores `If-Match` on DELETE (MinIO RELEASE.2026-10-23
  does), an external overwrite of an unversioned source is lost;
- on any backend, an external overwrite that keeps the same bytes but changes
  only metadata (same ETag) passes `If-Match` and is lost.

A bucket with versioning suspended behaves like an unversioned one here: its
objects carry the `null` version, which a new write replaces in place, so `null`
does not identify one state. An external rewrite with the same bytes but
different metadata can then be copied and later restored without any check
noticing it; the destination keeps the rewritten metadata.

Enable bucket versioning (status Enabled, not Suspended) to keep that data:
deletes then only add a marker, and every write gets its own version.

### Partial directory deletion

`delete_file` with a trailing `/` attempts every batch. If S3 refuses any keys,
its tool error is `PARTIAL_DELETE`: `details.deleted` is the number of confirmed
deletions and `details.failed_count` is the number of failed keys. The message
names the first failed key and its storage code (for example `AccessDenied`).
Keys missing from both S3 result lists count as failures with `STORAGE_ERROR`.
A permission revoked while deleting stops further requests immediately.

### Tool annotations (auto-approval hints)

All ten tools advertise MCP `readOnlyHint`/`destructiveHint`/`idempotentHint`
annotations so a client (e.g. Claude Desktop) can auto-approve reads and
still ask before writes. The 7 read tools (`list_roles`, `list_buckets`,
`list_files`, `bucket_summary`, `read_file`, `get_object_metadata`,
`presigned_url`) are `readOnlyHint: true`. The 3 write tools
(`upload_file`, `copy_object`, `delete_file`) are not, and all three are
also flagged `destructiveHint: true`: none of them checks whether
something already exists at the destination before overwriting it (S3
`PutObject`/`CopyObject` semantics), and `delete_file` removes an object
outright. None of the three write tools advertises `idempotentHint`. A
repeated `upload_file` on a bucket with S3 object versioning enabled creates
a new object version, so "no additional effect on repeat" does not hold for
every bucket ASM can point at (AWS, R2, MinIO, Wasabi).

If your client auto-approves read-only tools, review `presigned_url` by hand.
It is annotated `readOnlyHint: true` because it never modifies the bucket, but
it creates a live, shareable, credential-bearing download URL that anyone
holding it can use until it expires. Annotations are hints and enforce nothing.

## Connect by signing in

Use the server's MCP address, `https://asm.example.com/mcp` (with the base path
if ASM has one, for example `https://host/teamx/mcp`). Do not add an
`Authorization` header: an app that sends one never starts the sign-in.

The first time, the app opens a browser. Sign in to ASM as usual, check the
approval page and choose **Allow**. Leave "Allow this app to change and delete
files" unticked unless the app needs to write. The connection lasts 7 days by
default; then the app opens the browser again. Your apps are listed under
**MCP tokens → Connected apps**, where you can disconnect them.

### Claude Code

```bash
claude mcp add --transport http another-s3-manager https://asm.example.com/mcp
```

Then run `/mcp` in Claude Code, pick the server and choose to authenticate.

### Claude.ai and Claude Desktop

**Settings → Connectors → Add custom connector**, enter the MCP address, then
**Connect**. Claude.ai connects from Anthropic's servers, so ASM must be
reachable from the internet at `PUBLIC_URL`.

### VS Code

`.vscode/mcp.json` (or **MCP: Add Server** from the command palette):

```json
{
  "servers": {
    "another-s3-manager": {
      "type": "http",
      "url": "https://asm.example.com/mcp"
    }
  }
}
```

Start the server from the file or the MCP view; VS Code asks to sign in.

### ChatGPT

Add a connector with the MCP address and OAuth authentication (developer mode
may need to be on for your workspace). Like Claude.ai, ChatGPT connects from
the cloud, so ASM must be reachable from the internet.

### Cursor, MCP Inspector and other apps

Apps that do not identify themselves by a web address need an entry from the
operator in [`mcp_oauth.clients`](mcp.md#settings). Each entry lists the exact addresses the app returns
to after sign-in:

```json
"mcp_oauth": {
  "enabled": true,
  "clients": [
    {
      "id": "adm_cursor",
      "name": "Cursor",
      "redirect_uris": ["cursor://anysphere.cursor-mcp/oauth/callback", "http://localhost/callback"]
    },
    {
      "id": "adm_inspector",
      "name": "MCP Inspector",
      "redirect_uris": ["http://localhost/oauth/callback"]
    }
  ]
}
```

Cursor's return address differs between versions and is not yet confirmed:
older builds use `cursor://anysphere.cursor-mcp/oauth/callback`, newer ones
reportedly a `http://localhost` address. The snippet lists both; adjust it to
what your Cursor uses. MCP Inspector's `http://localhost:6274/oauth/callback`
is unconfirmed too.

A `localhost`, `127.0.0.1` or `[::1]` address matches any port, so
`http://localhost/oauth/callback` also covers `http://localhost:6274/oauth/callback`.
If the approval flow ends with "This app's return address isn't allowed",
the app uses another address: add it to `redirect_uris`.

Then give the app the client ID, with no secret. In Cursor's `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "another-s3-manager": {
      "url": "https://asm.example.com/mcp",
      "auth": { "CLIENT_ID": "adm_cursor" }
    }
  }
}
```

In MCP Inspector, choose Streamable HTTP, enter the MCP address and set the
client ID to `adm_inspector` in the authentication settings.

### Moving from a token to sign-in

1. Remove the `Authorization` header (or the token setting) from the app's
   config, or remove the server and add it again without it.
2. Reconnect: the app now offers the browser sign-in.
3. Revoke the old token under **MCP tokens** once the app works.

### One connection per app

Each app keeps its own sign-in. Do not copy one app's stored credentials to
other machines or parallel processes: every refresh replaces the refresh token,
and a replaced one used again ends the connection for safety. Connect each
machine or process separately.

## Connect with a personal token

### Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json`
(macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "another-s3-manager": {
      "type": "http",
      "url": "https://your-app.example.com/mcp",
      "headers": {
        "Authorization": "Bearer as3m_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

Note: `"type": "http"` is required by clients that don't auto-detect
Streamable HTTP transport (VS Code MCP, some SDK builds). Both `/mcp` and
`/mcp/` work. The bare form is served directly, with no redirect.

Restart Claude Desktop. The tools should appear under the MCP icon.

### Cursor

Edit `~/.cursor/mcp.json` (or via Cursor settings → Extensions → MCP):

```json
{
  "mcpServers": {
    "another-s3-manager": {
      "type": "http",
      "url": "https://your-app.example.com/mcp",
      "headers": {
        "Authorization": "Bearer as3m_YOUR_TOKEN_HERE"
      }
    }
  }
}
```

### Codex / generic SDK

For the Anthropic Agent SDK or other custom clients:

```python
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async with streamablehttp_client(
    "https://your-app.example.com/mcp",
    headers={"Authorization": "Bearer as3m_YOUR_TOKEN_HERE"},
) as (read, write, _):
    async with ClientSession(read, write) as session:
        await session.initialize()
        tools = await session.list_tools()
```

## Troubleshooting

### Sign-in problems

The approval page and `/oauth/error` explain what went wrong in plain words.
The most common:

| Message or error                                   | What to do                                                                                                      |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| "This app isn't allowed to connect to this server" | The app is not on `trusted_client_hosts` and not in `clients`. Ask the admin to add it.                         |
| "This app's return address isn't allowed"          | The app returns to an address not listed for it. The admin adds the exact address to the app's `redirect_uris`. |
| "The app asked to connect to a different server"   | The app's server address does not match `PUBLIC_URL` plus `/mcp`. Fix the address in the app.                   |
| "Connecting apps is turned off on this server"     | `mcp_oauth.enabled` is `false`. Existing connections are paused.                                                |
| "Too many sign-ins are in progress"                | Wait a minute and start again from the app.                                                                     |
| "This request expired" / "already answered"        | Start again from the app. A restart of ASM also ends requests in progress.                                      |
| `invalid_grant` in the app                         | The connection ended: expired, disconnected, or OAuth was turned off. Connect again.                            |
| HTTP 401 with `WWW-Authenticate` from `/mcp`       | The token was refused. A sign-in app reconnects; for a personal token, see the codes below.                     |

`POST /oauth/token` and `POST /oauth/revoke` answer HTTP 429 with
`Retry-After: 60` when a client or IP sends too many requests in a minute. For
revocation this deviates from RFC 7009, which always expects 200: a client that
gets 429 should retry later. Disconnecting the app in ASM always works.

### `READ_ONLY_GRANT`

The app was connected read-only. Disconnect it under **MCP tokens → Connected
apps** and connect again with "Allow this app to change and delete files"
ticked.

### `INVALID_TOKEN` error

- Token may have been revoked. Check the `/api-tokens` page.
- Copied with extra whitespace or truncated? Tokens are exactly 48 chars
  including the `as3m_` prefix.
- The user account that created the token may have been deleted.

### `PAT_NOT_ALLOWED` error

The server's `mcp_oauth.personal_tokens` setting does not allow personal
tokens for your account. The token is kept, not revoked. Ask an admin, or
[connect by signing in](#moving-from-a-token-to-sign-in) if the server has it on.
See [Limit who may use personal tokens](mcp.md#limit-who-may-use-personal-tokens).

### `BINARY_CONTENT` error

The file's extension or content sniff suggests it's binary. Either:

- Confirm the file really is text and pass `force_text=true`
- Add the extension to `mcp_text_extensions` in admin Settings
- Skip the file

### `READ_ONLY_TOKEN` / `READ_ONLY_SERVER`

- `READ_ONLY_TOKEN`: your token was created with read-only flag set. Make
  a new token with read-only off.
- `READ_ONLY_SERVER`: server config has `mcp_disable_writes=true`. An
  admin must change it in Settings. A tool that was already running can end with
  it too.

### `FILE_TOO_LARGE`

Two tools raise this error, each with its own limit. Check which one raised
it:

- `read_file`: the file exceeds the smaller of (per-token cap,
  server-level `mcp_global_max_read_bytes`). Either:
  - Use the `presigned_url` tool to hand out a time-limited download link and
    fetch the file directly. This bypasses the read cap and works for binary
    files too, as `read_file` suggests on `BINARY_CONTENT`
  - Make a new token with a higher `max_read_bytes` (admin can raise the
    per-token cap up to 10 MB)
  - Use a non-MCP download path (web UI, direct S3 client) for large files
- `upload_file`: the payload exceeds the server-wide `max_file_size`
  setting (the same limit the web UI's upload form enforces; there is no
  per-token override for uploads). Reduce the file size or ask an admin to
  raise `max_file_size` in Settings. A request whose declared size is
  clearly over the limit may instead be rejected at the transport level
  (HTTP 413 on the `/mcp` request itself, before `upload_file` runs): the
  same limit, enforced earlier.

## Security best practices

- Never commit tokens to source control. Treat them like passwords.
- Use read-only tokens unless write access is explicitly needed. The
  default in the create modal is read-only for this reason.
- Revoke and replace tokens every few months, and after personnel changes or
  device migrations.
- Use one token per agent. If one is compromised, you can revoke it without
  affecting the others.
- Use HTTPS only. The token is passed in a header; without TLS, it's
  visible in transit.
- Prefer signing in over tokens for people: a connection expires on its own,
  follows SSO, and shows up under Connected apps.

## Self-host configuration reference

Set on the admin Settings page or with
[`asm config apply`](configuration.md#with-asm-config):

| Field                           | Default            | Purpose                                                                                                                                                                                            |
| ------------------------------- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mcp_enabled`                   | `true`             | Global kill-switch. When `false`, `/mcp/*` returns 503. Hot-reload.                                                                                                                                |
| `mcp_disable_writes`            | `false`            | Server-level read-only. Forces all tokens to read-only. Hot-reload.                                                                                                                                |
| `mcp_text_extensions`           | `[]`               | Per-deployment extension to the built-in text-extension whitelist for `read_file`.                                                                                                                 |
| `mcp_global_max_read_bytes`     | `10485760` (10 MB) | Server-level cap on `read_file` size. Cannot exceed 10 MB hard ceiling.                                                                                                                            |
| `mcp_summary_max_keys`          | `50000` (min 1000) | Keys the `bucket_summary` walk may visit per call. Larger buckets get an honest partial summary (`complete: false`, per-prefix `coverage`, a `note` explaining what may under-report — see below). |
| `mcp_summary_prefix_scan_pages` | `20`               | Pages (1000 entries each) `bucket_summary` may spend enumerating prefixes at a level before flagging `prefix_list_complete: false`.                                                                |
| `mcp_list_page_size`            | `1000`             | Default page size for `list_files` when the agent omits `max_keys`.                                                                                                                                |
| `mcp_list_max_page_size`        | `10000`            | Hard ceiling on the `max_keys` an agent may request via `list_files`; larger values are clamped, not rejected.                                                                                     |

`mcp_oauth` (sign-in for apps and `personal_tokens`) is set by the operator, not on
the Settings page. See [Sign in through ASM](mcp.md#settings)
and [Limit who may use personal tokens](mcp.md#limit-who-may-use-personal-tokens).

MCP tool calls are covered by Prometheus metrics (`as3m_mcp_tool_calls_total`,
`as3m_mcp_tool_response_bytes`, etc.). See [observability.md](observability.md).

[MCP threat model](mcp.md#threat-model)
