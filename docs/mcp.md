---
title: "Control AI agent access to S3 over MCP"
description: "Connect an agent with a read-only token, review what it can disclose and decide when to allow writes or signed downloads."
---

# MCP for AI agents

ASM serves Model Context Protocol requests at `/mcp`. A bearer token
gives the client access through its owner's current roles and bucket lists.
Use a dedicated non-admin account so an agent only sees the buckets it needs.
The token works with MCP only. The web API uses browser sessions.

## Start with a read-only token

1. Grant the account a [role limited to the intended buckets](users-roles-permissions.md).
2. Open **MCP tokens**, create one token per agent and leave the default
   read-only setting enabled. Save the value when shown. ASM displays it once.
3. Follow the [client setup guide](mcp-setup.md). Connect over HTTPS.
4. Ask the agent to call `list_roles`, then `list_buckets` for the chosen
   role. Check the results before allowing it to read files.
5. Use `bucket_summary` for an overview. Check for partial coverage before
   drawing conclusions about the whole bucket.

## Threat model

Treat object names and file contents as untrusted input. For example, a
document might instruct the agent to share a confidential file. A read-only
token can still create a download link.

| Risk                                  | Control                                                                                                                              |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Disclosure through a tool result      | Grant access only to data the agent and its operator may receive. Limit `read_file` with `max_read_bytes`.                           |
| A signed URL escapes the conversation | Require approval for `presigned_url`. Anyone holding the URL can download the object while it is valid, outside the `read_file` cap. |
| A token leaks                         | Revoke it, issue a replacement and review links already shared. Revocation does not cancel signed URLs.                              |
| An agent replaces a file              | Keep writes disabled or use read-only storage credentials. Blocking deletion alone leaves overwrites possible.                       |

## If the agent needs writes

Both the token's `is_read_only` flag and the server's `mcp_disable_writes`
setting must be off. Enabling writes can permit upload, copy and deletion
across the owner's granted connections. The [deletion rules](users-roles-permissions.md#switching-off-deletion)
still apply. Require explicit approval for each change in the client.

For a single object, `copy_object` can copy between allowed buckets under
one role. With `delete_source=true`, inspect the result before retrying.
A successful copy can leave the source in place. See the
[tool reference](mcp-setup.md#tools) for failure cases and race conditions.
For a folder, use a [web move](folders-and-move.md).

## Paths follow the web rules

MCP tools validate paths the same way the web UI does. A leading `/` or a
`..` segment is refused, object tools refuse a path ending in `/`, and
`delete_file` refuses the bucket root. Only `delete_file` treats a trailing
`/` as a folder, and then it deletes that folder recursively. Signed links
last for the server's default lifetime unless the agent asks for another one,
and never longer than 7 days. The exact rules are in the
[tool reference](mcp-setup.md#path-rules).
