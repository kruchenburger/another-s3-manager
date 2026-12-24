---
title: "Control AI agent access to S3 over MCP"
description: "Connect an agent with a read-only token, review what it can disclose and decide when to allow writes or signed downloads."
---

# MCP for AI agents

ASM serves the Model Context Protocol at `/mcp`. An app connects in one of two
ways, and either way it acts with the person's **current** roles and bucket
lists. Neither works with the web API.

| Way                               | Who sets it up                                                                                  | Best for                                      |
| --------------------------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------- |
| **Sign in through ASM** (OAuth)   | The person adds the server address to the app and approves it in the browser. No token to copy. | People using Claude, VS Code, ChatGPT, Cursor |
| **Personal MCP token** (`as3m_…`) | The person creates a token and pastes it into the app's config.                                 | CI, scripts and headless agents               |

Sign-in is off until an admin turns it on: [Sign in through ASM](#sign-in-through-asm-oauth).
Client steps for both ways: [client setup](mcp-setup.md).

## Start with a read-only token

1. Create a dedicated non-admin user with a
   [role limited to the intended buckets](users-roles-permissions.md).
2. In **MCP tokens**, create one token per agent. Read-only is the default.
   The value is shown once.
3. Connect the client over HTTPS: [client setup](mcp-setup.md).
4. Have the agent call `list_roles`, then `list_buckets`, and check the result.
5. `bucket_summary` gives an overview. On large buckets its coverage is partial.

## Threat model

Object names and file contents are untrusted input: a document can tell the
agent to share a confidential file.

| Risk                                 | Control                                                                                                                               |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| Disclosure through a tool result     | Grant only data the agent may receive. Cap `read_file` with `max_read_bytes`.                                                         |
| A signed URL leaves the conversation | Require approval for `presigned_url`. A read-only token can create one, anyone holding it can download, and it bypasses the read cap. |
| A token leaks                        | Revoke and replace it. Revocation does not cancel signed URLs: review links already shared.                                           |
| An agent replaces a file             | Keep writes off or use read-only storage credentials. Blocking deletion still allows overwrites.                                      |

## Limit who may use personal tokens

The setting `mcp_oauth.personal_tokens` decides who may create and use personal MCP
tokens:

| Value           | Who may use tokens |
| --------------- | ------------------ |
| `all` (default) | Everyone           |
| `admins`        | Admins only        |
| `off`           | Nobody             |

```bash
printf '"admins"' | docker compose exec -T app \
  asm config set /mcp_oauth/personal_tokens --value-json - --yes
```

- A refused token answers `PAT_NOT_ALLOWED` and creating one answers 403.
- Tokens are **not revoked**: switching back to `all` makes them work again.
  Scripts and CI jobs that use a non-admin's token stop working at the moment
  you switch, so check the admin token list first.
- An admin's own token keeps working under `admins`, also without SSO.
- The refusal tells the person to remove the `Authorization` header and connect
  with SSO. An app that still sends a token never offers the browser sign-in:
  [Moving from a token to sign-in](mcp-setup.md#moving-from-a-token-to-sign-in).
- Only the operator can change it, as [every `mcp_oauth` setting](#settings).
- Rolling back to 1.7.x re-enables every token ([Going back](database.md#going-back)).

## Passwords and personal tokens

- A password **reset** revokes all personal tokens of the account: an
  administrator's reset (through the API also of their own account) or
  `reset_admin_password` on the server. Create new ones and update the clients.
- A start that applies a new `ADMIN_PASSWORD` (with or without
  `ADMIN_PASSWORD_FORCE`) is a reset of `admin`. A start that finds the password
  already applied revokes nothing.
- **Changing your own password** keeps your personal tokens.
- [Unlinking SSO](sso.md#unlink-and-remove) revokes them too.

Apps connected by sign-in end in both cases:
[What ends a connection](#what-ends-a-connection).

## Sign in through ASM (OAuth)

With `mcp_oauth.enabled`, an MCP app connects with nothing but the server
address. The app opens a browser, the person signs in the way they sign in to
the web UI (SSO, or a password where [`LOCAL_LOGIN`](sso.md#local-recovery-and-account-lifecycle)
allows it) and approves the app. It works without SSO too: any account that
may sign in to the web UI may connect an app.

```bash
printf 'true' | docker compose exec -T app \
  asm config set /mcp_oauth/enabled --value-json - --yes
```

Requirements:

- `PUBLIC_URL` is set to the address people use, with the base path if any.
  It must be `https://`. Plain `http://` is accepted only for `localhost`,
  `127.0.0.1` and `[::1]`, for trying ASM on your own machine. Every address
  ASM gives to apps comes from `PUBLIC_URL`, never from the request.
- Under a base path, the reverse proxy routes two paths from the host root:
  [Single sign-on and MCP apps](path-prefix.md#single-sign-on-and-mcp-apps).
- Behind a reverse proxy, set uvicorn's `FORWARDED_ALLOW_IPS` to the proxy's
  address so per-client limits see the real client IP. Otherwise every request
  shares the proxy's IP and the limits act as one global limit.

### Settings

Only the operator changes `mcp_oauth`; the admin pages can't. Use
[`asm config set /mcp_oauth/<key>`](configuration.md#with-asm-config) as above, or edit
the [managed file](configuration.md#managed-file). ASM follows the change without a
restart. `MCP_OAUTH_ENABLED=true|false` overrides `enabled`.

To add an app that ASM doesn't know, set `clients` to the whole list:

```bash
docker compose exec -T app asm config set /mcp_oauth/clients --value-json - --yes <<'JSON'
[
  {
    "id": "adm_cursor",
    "name": "Cursor",
    "redirect_uris": ["cursor://anysphere.cursor-mcp/oauth/callback", "http://localhost/callback"]
  }
]
JSON
```

| Key                      | Default                                      | Meaning                                                                                                                                                                                                                                                                                                                |
| ------------------------ | -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`                | `false`                                      | Apps may connect by signing in. Turning it off pauses every connected app (see below).                                                                                                                                                                                                                                 |
| `clients_allowed`        | `known`                                      | `known`: apps on `trusted_client_hosts` plus `clients`. `configured`: only `clients`. `any`: also any other app that names itself by an https address; it is shown as "Unknown app" and may send access only to the person's own computer.                                                                             |
| `trusted_client_hosts`   | `["claude.ai", "vscode.dev", "chatgpt.com"]` | Host names whose apps connect on their own: Claude Code, Claude.ai and Claude Desktop (`claude.ai`), VS Code (`vscode.dev`), ChatGPT (`chatgpt.com`). The VS Code and ChatGPT hosts are not yet confirmed against those apps; if one is refused, add its host here.                                                    |
| `clients`                | `[]`                                         | Apps the admin adds: `id` (`adm_` plus lower-case letters, digits, `_` or `-`), `name`, and 1–10 exact `redirect_uris`. A loopback URI (`http://localhost`, `127.0.0.1` or `[::1]`) matches any port, with the same path; everything else must match exactly. An app scheme such as `cursor://…` is allowed here only. |
| `grant_days`             | `7` (1–30)                                   | How long a connection lasts from approval. Use does not extend it. Lowering it shortens existing connections at once.                                                                                                                                                                                                  |
| `access_token_minutes`   | `60` (5–240)                                 | Lifetime of each access token; the app refreshes it silently.                                                                                                                                                                                                                                                          |
| `recent_sign_in_minutes` | `15` (5–60)                                  | Approving needs a sign-in this recent; an older web session gets "Confirm it's you".                                                                                                                                                                                                                                   |
| `allow_admin_accounts`   | `true`                                       | `false` refuses admin accounts and ends their existing connections.                                                                                                                                                                                                                                                    |
| `personal_tokens`        | `all`                                        | Who may use personal tokens: [see below](#limit-who-may-use-personal-tokens). Read even when `enabled` is `false`.                                                                                                                                                                                                     |

`asm config set` refuses an invalid value and changes nothing. In a managed file an
invalid value makes the whole file invalid: requests answer 503 with the reason until
you fix it.

### What people see

- **Approval page.** It names the app ("Known app: claude.ai", "Added by your
  administrator" or "Unknown app"), where access goes, and the account that is
  signed in ("Not you?" switches it). Admins see a warning that the app gets
  every bucket they can see. The box "Allow this app to change and delete
  files" is always shown and **unticked**: leave it, and the app can only read.
  To give an app write access later, disconnect it and connect it again.
- **A connection lasts `grant_days`** (7 days by default) from approval, then
  the app opens the browser again. A person removed from SSO keeps MCP access
  until then: at most `grant_days` plus `recent_sign_in_minutes` (7 days and
  15 minutes by default). Disable the account in ASM to cut it at once.
- **Connected apps** on the MCP tokens page lists each app with its access,
  last use, expiry and state, with **Disconnect**.
- Signing out of the web UI does not disconnect apps, as it does not revoke
  personal tokens.

### What ends a connection

Every request an app makes runs the same check, so these take effect on the
app's next request:

| Event                                                                                   | Effect on connected apps                                                                                                                                                                   |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Disconnect in Connected apps                                                            | That app ends.                                                                                                                                                                             |
| Account disabled, deleted or replaced                                                   | Ends all. Enabling the account again does not bring them back.                                                                                                                             |
| Password changed or reset, all sessions ended, SSO linked or unlinked                   | Ends all.                                                                                                                                                                                  |
| `LOCAL_LOGIN` tightened so the account may no longer sign in with a password            | Ends the apps approved after a password sign-in. Apps approved through SSO keep working.                                                                                                   |
| SSO access expired (`sync` mapping, no SSO sign-in for 7 days)                          | Ends all.                                                                                                                                                                                  |
| The app removed from `clients` or `trusted_client_hosts`, or `clients_allowed` narrowed | Ends that app.                                                                                                                                                                             |
| `allow_admin_accounts: false`                                                           | Ends admins' apps.                                                                                                                                                                         |
| `grant_days` lowered                                                                    | Shortens every connection at once.                                                                                                                                                         |
| `enabled: false`, or MCP turned off                                                     | **Pauses** all: `/mcp` refuses them. Connected apps shows "Paused", with Disconnect, for the ones that would work again; expired or ended ones show that. They are kept until they expire. |
| `PUBLIC_URL` changed                                                                    | All refused: everyone connects again.                                                                                                                                                      |
| Role grants changed                                                                     | Nothing ends: the app follows the new roles on its next request.                                                                                                                           |

Personal tokens follow a different rule for passwords: a reset revokes them,
changing your own password doesn't ([Passwords and personal tokens](#passwords-and-personal-tokens)).

After OAuth is turned back on, paused connections work again on the server,
but most apps have dropped them already: an app that tries to refresh while
OAuth is off gets `invalid_grant` and forgets its sign-in. In practice people
connect again after OAuth is re-enabled.

## If the agent needs writes

- Turn off both the token's `is_read_only` and the server's `mcp_disable_writes`.
  For an app connected by sign-in, tick "Allow this app to change and delete
  files" when approving it.
- Writes allow upload, copy and deletion on every role the owner holds. The
  [deletion rules](users-roles-permissions.md#switching-off-deletion) still apply.
- Require approval for each change in the client.
- `copy_object` with `delete_source=true` can succeed at copying and leave the
  source. Inspect the result before retrying: [tool reference](mcp-setup.md#tools).
- For a folder, use a [web move](folders-and-move.md).

## Paths

Same rules as the web UI. Refused: a leading `/`, a `..` segment, a trailing
`/` on object tools, the bucket root in `delete_file`. Only `delete_file`
treats a trailing `/` as a folder, and then deletes it recursively. Signed
links use the server's default lifetime unless the agent asks for another,
7 days at most. Details: [path rules](mcp-setup.md#path-rules).
