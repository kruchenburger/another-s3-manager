---
title: "MCP server for S3: let AI agents browse buckets safely"
description: "Connect Claude Desktop, Cursor or Codex to S3 through the Another S3 Manager MCP server. How tokens work, what an agent can and cannot do, and the threat model."
---

# MCP for AI agents

ASM exposes an [MCP](https://modelcontextprotocol.io/) server at `/mcp`. An agent
authenticates with a bearer token (`Authorization: Bearer as3m_...`) and gets ten tools:
seven read tools (`list_roles`, `list_buckets`, `list_files`, `bucket_summary`,
`read_file`, `get_object_metadata`, `presigned_url`) and three write tools
(`upload_file`, `copy_object`, `delete_file`).

Setup for each client is in [MCP client setup and reference](mcp-setup.md). This page
is about what you are agreeing to.

## What an agent can reach

A token belongs to a user and carries **that user's roles and buckets**: the same
role grants, the same bucket allow-lists, and the same deletion gates
([instance-wide and per role](users-roles-permissions.md#switching-off-deletion)).
Roles are re-read on every call, so removing a grant takes effect immediately. The
token itself cannot be used against the regular `/api/*` web endpoints.

## Threat model

| Risk | What ASM does | What is left to you |
| --- | --- | --- |
| Agent writes or deletes by mistake or by prompt injection | Tokens are **read-only by default** (the create dialog starts read-only). Server-wide `mcp_disable_writes` forces every token read-only. Deletion obeys `DISABLE_DELETION` and each role's `allow_delete`. | Keep tokens read-only unless the task needs writes. Enable bucket versioning so a delete only adds a marker. |
| Agent overwrites an object | Nothing blocks it: `upload_file` and `copy_object` follow S3 semantics and replace an existing key. All three write tools are marked `destructiveHint`. | Use versioning; do not allow writes to buckets that must not change. |
| Agent pulls a lot of data into its context | `read_file` is capped per token (default 1 MB, ceiling 10 MB) and by a server limit. `list_files` is bounded and flags truncation. `bucket_summary` is honest about partial coverage. | The cap applies to `read_file` only. `presigned_url` hands out a link that is not capped. |
| A link minted by the agent leaks | `presigned_url` links expire, up to 7 days. | Treat it as sensitive: it is credential-bearing. Do not blanket-auto-approve it even though it is marked read-only. |
| Token theft | Tokens are shown once and stored as a SHA-256 hash. At most 10 active tokens per user. Revoke any time without touching web sessions. Under SSO sync mapping a token stops working seven days after the owner's last SSO login. | Use HTTPS, one token per agent, rotate, never commit a token. |
| Endpoint you do not want exposed | `mcp_enabled=false` makes `/mcp` answer 503. | Put `/mcp` behind the same proxy rules as the rest of ASM. |
| Wider access than the storage policy | ASM's checks are an extra layer. | Give the role's credentials only the S3 permissions it needs; for read-only use `s3:ListBucket` + `s3:GetObject`. |

!!! warning "Agents are not a security boundary"
    Tool annotations are hints to the client. A client that auto-approves "read-only"
    tools will auto-approve `presigned_url`. The real limits are the token flags,
    the role grants and the storage policy.

## Moves are guarded

A single-object `copy_object(delete_source=true)` copies the exact ETag/version it
read, rechecks the source before deleting, and reports `copied: true, moved: false`
with a reason if anything changed. Details and the remaining race window are in the
[reference](mcp-setup.md).

## A safe starting point

1. Create a **read-only** token for one agent.
2. Grant its user a role limited to the buckets the agent needs.
3. Point the agent at `list_roles`, then `bucket_summary` for a first look.
4. Turn on writes later, per token, only if needed.
