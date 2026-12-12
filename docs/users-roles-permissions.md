---
title: "Grant bucket access and control deletion in ASM"
description: "Assign storage roles to users, understand what admins can do and choose between blocking deletion and enforcing read-only storage."
---

# Users, roles and permissions

A user signs in to ASM. A [role](providers.md) tells ASM how to connect
to storage. Granting a role lets a user operate through that connection
subject to both ASM rules and the storage policy.

## Give someone access to one bucket

1. In **Admin Console → Roles**, create a connection and set
   `allowed_buckets` to the single bucket name, for example `["reports"]`.
2. In **Admin Console → Users**, grant that role to a non-admin account.
   Check its other roles for overlapping access.
3. Sign in as that user and verify the bucket list. An admin account
   automatically gets every configured role.

An empty or omitted `allowed_buckets` removes the bucket restriction.
ASM has no prefix rules or per-user upload and delete permissions.
For different access levels to the same bucket, use separate roles with
different storage credentials.

## Switching off deletion

| Setting                                                                            | Who it affects                             |
| ---------------------------------------------------------------------------------- | ------------------------------------------ |
| `DISABLE_DELETION=true` in the environment or `"disable_deletion": true` in config | Everyone on this instance                  |
| `"allow_delete": false` on a role                                                  | Everyone using that role, including admins |

Either instance setting blocks deletion even if a role allows it. Omitting
`allow_delete` permits deletion at the role level. A non-boolean value
denies it, including the string `"true"`.

These checks cover file and folder deletion, [moves and cleanup](folders-and-move.md),
and MCP `delete_file` and `copy_object` with `delete_source=true`.
ASM checks access again before destructive storage requests, including retries.
A change during a job can stop later requests. It cannot undo completed ones.

<!-- prettier-ignore -->
!!! warning "Blocking deletion still permits overwrites"
    Uploading or copying to an existing key can replace its contents.
    For read-only access, use [storage credentials with read permissions only](providers.md#aws-iam-policy-for-browsing-and-downloading).

## Change or withdraw access

- **Disable** blocks sign-in and invalidates web sessions. Enabling the
  account again can restore unrevoked MCP tokens. Revoke tokens individually
  if they should remain unusable.
- **Change a local password** to invalidate existing web sessions.
  Signing out only clears the browser cookie.
- **Remove a role grant** to withdraw access through that role. Treat
  previously issued download links as usable until they expire.

For accounts provisioned at sign-in, review [OIDC mapping and account recovery](sso.md).
Deleting an account can allow it to be created again at the next eligible
login. Disable it to prevent that. See also [MCP token restrictions](mcp.md).
