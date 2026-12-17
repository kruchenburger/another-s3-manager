---
title: "Control AI agent access to S3 over MCP"
description: "Connect an agent with a read-only token, review what it can disclose and decide when to allow writes or signed downloads."
---

# MCP for AI agents

ASM serves the Model Context Protocol at `/mcp`. A bearer token acts with its
owner's current roles and bucket lists. It works with MCP only, not the web API.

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

| Risk                                  | Control                                                                                              |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Disclosure through a tool result      | Grant only data the agent may receive. Cap `read_file` with `max_read_bytes`.                        |
| A signed URL leaves the conversation  | Require approval for `presigned_url`. A read-only token can create one, anyone holding it can download, and it bypasses the read cap. |
| A token leaks                         | Revoke and replace it. Revocation does not cancel signed URLs: review links already shared.                                    |
| An agent replaces a file              | Keep writes off or use read-only storage credentials. Blocking deletion still allows overwrites.     |

## Limit who may use personal tokens

`mcp_oauth.personal_tokens` in `config.json` decides who may create and use
personal MCP tokens:

| Value             | Who may use tokens |
| ----------------- | ------------------ |
| `all` (default)   | Everyone           |
| `admins`          | Admins only        |
| `off`             | Nobody             |

```json
"mcp_oauth": { "personal_tokens": "admins" }
```

- A refused token answers `PAT_NOT_ALLOWED` and creating one answers 403.
- Tokens are **not revoked**: switching back to `all` makes them work again.
  Scripts and CI jobs that use a non-admin's token stop working at the moment
  you switch, so check the admin token list first.
- An admin's own token keeps working under `admins`, also without SSO.
- The setting lives in `config.json` only. The admin Settings page keeps it
  and refuses to change it. With any other value ASM keeps running, but every
  request that reads the configuration answers 503 with the reason until the
  file is fixed.
- Rolling back to 1.7.x re-enables every token ([Going back](database.md#going-back)).

## If the agent needs writes

- Turn off both the token's `is_read_only` and the server's `mcp_disable_writes`.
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
