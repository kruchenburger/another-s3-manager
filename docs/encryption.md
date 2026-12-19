---
title: "Server-side encryption per role in ASM"
description: "Turn on SSE-S3, SSE-KMS or SSE-C for a storage role: the settings, the key variable and the approval for SSE-C, what ASM refuses and what changes for links."
---

# Server-side encryption per role

A [role](users-roles-permissions.md) can encrypt what ASM writes through it:
uploads, copies, moves and new folders, from the web UI and MCP. Set it in
**Admin Console → Roles → Encryption**, or in the
[settings file](configuration.md) you apply or manage.

| Mode    | In a file                                                             | Notes                                                                  |
| ------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| SSE-S3  | `"sse_type": "SSE-S3"`                                                | The storage service manages the keys.                                  |
| SSE-KMS | `"sse_type": "SSE-KMS"`, optional `"sse_kms_key_id": "<id>"`          | Without a key ID the bucket's default KMS key is used.                 |
| SSE-C   | `"sse_type": "SSE-C"`, `"sse_customer_key_env": "ASM_SSE_KEY_<ROLE>"` | You hold the key. ASM reads it from an environment variable.           |

Not every provider accepts every mode. Check your provider's docs before
turning on SSE-KMS or SSE-C.

## SSE-KMS key ID

- The key ID never appears in `GET /api/config`, the UI, logs or error
  messages. The downloaded configuration only says that one is set.
- Saving the role with an empty key ID keeps the stored one. To go back to
  the bucket's default key, tick "Use the bucket's default key instead of the
  stored key ID".

## SSE-C key

The key is never stored. Each role reads it from one variable
named after the role: `ASM_SSE_KEY_` plus the role name in upper case, with
every character other than A-Z and 0-9 replaced by `_`.

```yaml
environment:
  ASM_SSE_KEY_TEAM_A: "0123456789abcdef0123456789abcdef" # role "team-a"
```

- The key is the variable's value as it is: exactly 32 bytes, not base64.
- The Roles form shows the variable name. Renaming a role changes it, so set
  the new variable before saving the rename.
- Two SSE-C roles can't share a variable: `a-b` and `a_b` both map to
  `ASM_SSE_KEY_A_B`. A name with no letter A-Z or digit can't use SSE-C.
- A role saved in the UI can't use `SSE_KEY` or another role's variable.
  `SSE_KEY` belongs to the [s3manager environment roles](migrating-from-s3manager.md).

### Approve an SSE-C role

ASM sends the key to the role's endpoint with every request, and a role created in
the UI may point anywhere. So a role in the database gets its key only after you, the
operator, have approved its endpoint on the command line. Until then the Roles page
shows **Operator approval required**.

1. Create the role in the UI and set its `ASM_SSE_KEY_…` variable. Recreate the
   container.
2. Read the endpoint that `asm config status` prints for the role, and check that it
   is your storage.
3. Approve exactly that endpoint. Use `aws` for a role without an endpoint:

```bash
docker compose exec app asm config status
docker compose exec app asm config approve-sse billing --endpoint https://s3.example.com
```

The role works at once. If the command says `the endpoint differs from the stored
one`, somebody changed the role: check it again.

An approved role is locked in the UI: only its description, bucket access and delete
switch can change there, and it can be deleted. To change the endpoint, TLS settings,
credentials or encryption, use
[`asm config apply`](configuration.md#with-asm-config) and approve again.

- [Upgrading from 1.x](configuration.md#upgrade-from-1x) approves the roles whose
  variable is set at that moment.
- Roles in a [managed file](configuration.md#managed-file) need no approval. Check the
  endpoint in the file before you set the variable.
- [Recovering from a lost key](configuration.md#if-the-key-is-lost) and
  [moving from a managed file to the database](configuration.md#choose-or-switch-the-mode)
  remove all approvals.

### The endpoint needs HTTPS with certificate checks on

SSE-C is refused over plain HTTP and with certificate checks off
(`"verify_ssl": false`, or `S3_<n>_SKIP_SSL_VERIFICATION=true` for an
s3manager role). For a self-signed endpoint, mount its CA and point
`AWS_CA_BUNDLE` at it:

```yaml
environment:
  AWS_CA_BUNDLE: /certs/ca.crt
volumes:
  - ./ca.crt:/certs/ca.crt:ro
```

### No temporary links

A link can't carry the key, so an SSE-C role has none:

| Where        | What happens                              |
| ------------ | ----------------------------------------- |
| Web UI       | Copy URL is disabled, with the reason.    |
| API          | 409 `PRESIGN_UNAVAILABLE`.                |
| MCP          | `presigned_url` returns the same code. Agents use `read_file`. |

Download, preview and grid thumbnails go through ASM and keep working. An
SSE-C role reads only objects encrypted with its key.

## What ASM refuses

Saving is refused with 422 when two SSE-C roles share a variable, an encryption value
is invalid, or an SSE-C role's endpoint is plain HTTP or has certificate checks off.

In a [managed file](configuration.md#managed-file) these errors, and a key that is not
exactly 32 bytes, stop the start with one `CRITICAL` line and exit code 1.

In the database, a missing key or one of the wrong length costs only its role: ASM
starts, and the role refuses its requests until the variable is correct and ASM
restarts. A missing key has the same effect in a managed file.

Messages name the role and the variable, never the key.
