---
title: "Users, roles and permissions in Another S3 Manager"
description: "How access works in Another S3 Manager: roles are storage connections, users are granted roles, roles limit buckets, and deletion can be switched off per instance or role."
---

# Users, roles and permissions

## The model in one paragraph

A **role** is a storage connection (type, endpoint, credentials, optional bucket
allow-list). A **user** is granted roles. An **admin** gets every role. That is the
whole model: there is no per-user upload or delete permission and no prefix scoping.

## Who can see what

- A non-admin sees only the roles granted to them, and inside a role only the buckets
  in its `allowed_buckets` (empty means every bucket the credentials can list).
- Grants to roles that no longer exist in the config are ignored, and are pruned when
  a role is removed or created again under the same name, so a re-created name never
  inherits old grants.

## Switching off deletion

Deletion has two gates, both enforced in one place for the web UI, moves and MCP:

| Gate | Scope | How |
| --- | --- | --- |
| Instance | everyone | env `DISABLE_DELETION=true` or config `disable_deletion` |
| Role | everyone using the role, **admins included** | `"allow_delete": false` on the role |

```json
{ "name": "Archive", "type": "assume_role",
  "role_arn": "arn:aws:iam::123456789012:role/Archive",
  "allow_delete": false }
```

Details:

- It blocks deleting files and folders, the delete half of a move, cleanup of partial
  copies, and the MCP `delete_file` and `copy_object` with `delete_source`.
- If the field is absent the role allows deletion. A non-boolean value denies it.
- The instance-wide gate always wins.
- ASM rechecks the gate before every destructive S3 request, including SDK retries,
  so a change made mid-operation takes effect.
- **It does not stop overwriting.** Uploading or copying over an existing key is still
  allowed.

The UI reads the result from `/api/me` and disables Delete controls instead of letting
you click into an error.

## Accounts and passwords

- Admins can create, edit, disable and delete users and reset their passwords.
  Disabling an account ends its web sessions; enabling it restores unrevoked MCP
  tokens but not old sessions.
- Any user can change their own password (current password required). A password
  change signs the user out everywhere.
- Password policy is configurable, and an account can be forced to change its password
  at first login.
- Failed logins: three failures within an hour ban a non-admin username for an hour.
  Admins are exempt, so the predictable `admin` name cannot be locked out by a stranger.
  There is no IP rate limit; do that at the proxy.

Sessions are a JWT in an `httpOnly`, `Secure`, `SameSite=Strict` cookie, with CSRF
protection on every mutating request.

## Single sign-on

With OIDC, accounts are created at first login and roles come from ID-token claims.
See [Single sign-on](sso.md).

## MCP tokens

Each user can create tokens for AI agents; they carry that user's roles and buckets.
See [MCP for AI agents](mcp.md).
