---
title: "Server-side encryption per role in ASM"
description: "Turn on SSE-S3, SSE-KMS or SSE-C for a storage role: config.json fields, the key variable for SSE-C, what ASM refuses and what changes for links."
---

# Server-side encryption per role

A [role](users-roles-permissions.md) can encrypt what ASM writes through it:
uploads, copies, moves and new folders, from the web UI and MCP. Set it in
**Admin Console → Roles → Encryption** or in `config.json`.

| Mode    | `config.json`                                                         | Notes                                                                  |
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

The key never lives in `config.json`. Each role reads it from one variable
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

<!-- prettier-ignore -->
!!! warning "Check the role's endpoint before setting its key variable"
    The key goes to the role's endpoint with every request, and a role created
    in the UI may point anywhere. Read the endpoint in `config.json` first.
    Startup logs one line per SSE-C role:
    `role 'billing': server-side encryption SSE-C, type s3_compatible, key from ASM_SSE_KEY_BILLING, endpoint s3.example.com`.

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

### Once the variable is set, the role is operator-managed

- The Roles page marks it "key from environment".
- Only its description, buckets and delete switch can change in the UI. For
  the endpoint, TLS settings, credentials or encryption, edit `config.json`
  and restart.
- The UI can delete it but can't create one.

Choosing SSE-C in the UI before the variable exists works. The form shows
the variable name and says to set it to exactly 32 bytes and restart ASM.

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

ASM stops at startup, with one `CRITICAL` line and exit code 1, when:

- an SSE-C key is not exactly 32 bytes;
- two SSE-C roles share a variable;
- an encryption value is invalid;
- an SSE-C role's endpoint is plain HTTP or has certificate checks off. Saving
  such a role in the UI is refused with 422.

A missing SSE-C key is only a warning: ASM starts, and that role alone
refuses its requests until the variable is set and ASM restarts.

Messages name the role and the variable, never the key.
