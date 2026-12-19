---
title: "Grant bucket access and control deletion in ASM"
description: "Assign storage roles to users, understand what admins can do and choose between blocking deletion and enforcing read-only storage."
---

# Users, roles and permissions

A user signs in. A [role](providers.md) is a storage connection. A grant lets
the user work through that connection, within the storage policy.

## Give someone one bucket

1. **Admin Console → Roles**: create a role with `allowed_buckets` set to
   that bucket, for example `["reports"]`.
2. **Admin Console → Users**: grant the role to a non-admin user.
3. Sign in as that user and check the bucket list.

- Admins get every role.
- Omitting `allowed_buckets`, setting it to `null` or using `[]` allows every
  bucket the role's credentials can access. The role form and the roles table
  say "All buckets" for these. There is no "no buckets" value yet; one is
  planned for 2.0.0.
- To let someone sign in without access, do not grant a role with an empty
  list. Grant nothing, or for SSO users use an
  [`admit` mapping rule](sso.md#sign-in-without-access-admit).
- A nonempty list restricts the role to the listed buckets. Use a JSON array
  even for one bucket. ASM trims whitespace and lowercases each name before
  checking for duplicates.
- ASM rejects invalid names, duplicate names and malformed lists with HTTP 422
  on save. If the error is in `config.json`, requests return HTTP 503 until
  you fix the file. The error identifies the role and field.
- There are no prefix rules and no per-user upload or delete switches. For
  different access to one bucket, use two roles with different credentials.

## Switching off deletion

| Setting                                                              | Affects                                   |
| -------------------------------------------------------------------- | ----------------------------------------- |
| `DISABLE_DELETION=true` (env) or `"disable_deletion": true` (config) | Everyone on the instance                  |
| `"allow_delete": false` on a role                                    | Everyone using that role, admins included |

- Either setting is enough to block deletion.
- `allow_delete` omitted means allowed. Any non-boolean value, even `"true"`,
  means denied.
- Covered: file and folder deletion, [moves and cleanup](folders-and-move.md),
  MCP `delete_file` and `copy_object` with `delete_source=true`.
- ASM rechecks before every destructive request. A change stops the rest of
  a running job but does not undo what is done.

<!-- prettier-ignore -->
!!! warning "Blocking deletion still permits overwrites"
    An upload or copy to an existing key replaces it. For read-only access,
    use [read-only storage credentials](providers.md#aws-iam-policy-for-browsing-and-downloading).

## Withdraw access

| Action                  | Effect                                                                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Disable the account     | Blocks sign-in, ends web sessions and connected MCP apps. Enabling restores unrevoked MCP tokens, not apps: revoke the tokens to keep them dead. |
| Change a local password | Ends web sessions and connected MCP apps. Signing out only clears the browser cookie.                                                            |
| Remove a role grant     | Ends access through that role, for MCP tokens and apps too. Download links already issued work until they expire.                                |
| Delete the account      | An [OIDC](sso.md) login can create it again. Disable it to prevent that.                                                                         |

The change also stops operations that are already running: ASM checks access
before every request it sends to S3, including each page of a listing, each part
of an upload and each retry. A request already sent is not called back, and a
download whose data is already flowing finishes. If an upload was cut off between
its parts, the error says that an unfinished multipart upload was left in the
bucket; remove it with your storage provider's tools or a lifecycle rule.

Changing a role's storage settings (endpoint, region, credentials type, access key
ID or encryption) stops its running operations with "This role changed during the
operation. Start the operation again."

## Users without access

An account with no role grant and no admin flag can sign in but sees no
buckets: the home page says "No access yet. Ask an administrator to grant you
access." SSO users get there through an admit-only mapping rule; grant them
roles in **Admin Console → Users** (in `initial` mode) or through the role
mapping (in `sync` mode).

## MCP tokens and apps

A personal MCP token and an app connected by signing in act as their owner
with the owner's **current** roles: a grant added or removed applies on the
next request, with no reconnect. Neither can see more than the owner can in the
web UI. An admin's token or app sees every role. To keep admins out of apps,
set `mcp_oauth.allow_admin_accounts: false`; to keep personal tokens to admins,
set `mcp_oauth.personal_tokens: admins` ([MCP for AI agents](mcp.md)).

See also [MCP tokens](mcp.md) and [encryption per role](encryption.md).
