---
title: "From s3manager to ASM in 2 minutes"
description: "Swap the cloudlena/s3manager image for Another S3 Manager and keep your environment block: what each variable does, what changes and how to verify."
---

# From s3manager to ASM in 2 minutes

ASM reads the environment variables of
[cloudlena/s3manager](https://github.com/cloudlena/s3manager) v0.13.0. Each
instance becomes an ASM role. Your objects stay where they are.

## 1. Swap the image

```yaml
services:
  s3manager:
    image: ghcr.io/kruchenburger/another-s3-manager:latest # was: cloudlena/s3manager
    ports:
      - "8080:8080"
    environment:
      S3_1_NAME: minio # your existing block, unchanged
      S3_1_ENDPOINT: minio:9000
      S3_1_ACCESS_KEY_ID: minioadmin
      S3_1_SECRET_ACCESS_KEY: change-me
      S3_1_USE_SSL: "false"
      ALLOW_DELETE: "false"
      ADMIN_PASSWORD: "a-strong-password" # added, required
      COOKIE_SECURE: "false" # added, only for plain http://
    volumes:
      - asm-data:/app/data # added: users, grants, settings, signing key

volumes:
  asm-data:
```

- `ADMIN_PASSWORD`: with s3manager variables set, ASM refuses to start while
  the admin password is the built-in default. The log names the line to add,
  which can be `ADMIN_PASSWORD_FORCE: "1"` for one restart.
- The volume keeps the generated signing key. Without it every sign-in ends
  when the container is recreated. `JWT_SECRET_KEY` is optional and wins when set.
- `COOKIE_SECURE: "false"` is needed only over `http://` on a host other
  than `localhost`.

Sign in as `admin`. Only `admin` exists and it sees every role. Give other
people a [user and a role grant](users-roles-permissions.md), or set up
[single sign-on](sso.md).

## 2. What each variable does

`<n>` is 1, 2, 3…; reading stops at the first missing `S3_<n>_NAME`. Without
`S3_1_NAME`, the unnumbered variables define a first role named `Default`.
Ignored variables log a warning unless noted.

| Variable | What ASM does | Status |
| --- | --- | --- |
| `S3_<n>_NAME` | Role name. Unique, no commas or surrounding spaces. | Works |
| `S3_<n>_ENDPOINT` | `host[:port]`; unset or `s3.amazonaws.com` means AWS. A scheme is kept. A path, query or user info stops startup. | Works |
| `S3_<n>_REGION` | Role region. | Works |
| `S3_<n>_ACCESS_KEY_ID` | Required unless `USE_IAM` is true. | Works |
| `S3_<n>_SECRET_ACCESS_KEY` | Required unless `USE_IAM` is true. Kept in memory only: never in the database, the export, the API or logs. | Works |
| `S3_<n>_USE_IAM` | AWS SDK default credential chain. It also reads `AWS_ACCESS_KEY_ID` and profile files first. Keys given alongside are ignored. | Works differently |
| `S3_<n>_IAM_ENDPOINT` | Set `AWS_EC2_METADATA_SERVICE_ENDPOINT` instead. | Ignored |
| `S3_<n>_USE_SSL` | `https` or `http`. Must agree with a scheme in `ENDPOINT`. | Works |
| `S3_<n>_SKIP_SSL_VERIFICATION` | Turns certificate checks off for the role. | Works |
| `S3_<n>_SIGNATURE_TYPE` | `V4` and `V4Streaming` work. `V2` is signed with SigV4. `Anonymous` stops startup. | Works differently |
| `S3_<n>_BUCKET_LOOKUP` | `Path`, `DNS`, or `Auto`: path style except for AWS and Google Cloud Storage. | Works |
| `S3_<n>_PUBLIC_URL` | No public link templates. Unnumbered `PUBLIC_URL` is also ASM's address for single sign-on: `{key}` in it stops startup when SSO is configured. | Ignored |
| `S3_<n>_PRESIGN_URL` | Links are signed for the endpoint ASM connects to. | Ignored |
| `S3_<n>_BUCKETS` | ASM lists what the credentials see. Restrict with `BUCKET_NAME`. | Ignored |
| `PORT` | Listen port, default 8080. | Works |
| `ALLOW_DELETE` | `false` blocks deletes and [moves](folders-and-move.md) on every s3manager role, for admins and MCP too. | Works |
| `LIST_RECURSIVE` | One folder level at a time. | Ignored |
| `SHOW_VERSIONS` | Current versions only. | Ignored |
| `SHOW_METADATA` | `false` has no effect. | Ignored |
| `TZ` | Times use the browser's time zone. No warning. | Ignored |
| `BUCKET_NAME` | Limits every s3manager role to the listed buckets, in the web UI and MCP. A real restriction, not a list filter. Global only: `S3_<n>_BUCKET_NAME` is ignored. | Works differently |
| `SSE_TYPE` | `SSE` is SSE-S3, `KMS` is SSE-KMS, `SSE-C` is SSE-C. Every s3manager role [encrypts](encryption.md) uploads, copies, moves and new folders. Other values are ignored with a warning. | Works |
| `SSE_KEY` | With `KMS`: the key ID; unset means the bucket's default key. With `SSE-C`: the key, exactly 32 bytes. With `SSE` or alone: ignored with a warning. Never logged or shown. | Works differently |
| `TIMEOUT` | Fixed: 10 s connect, 30 s read. | Ignored |
| `ROOT_URL` | [Path prefix](path-prefix.md) ASM is served under, whether or not the proxy strips it. Open ASM through the proxy. | Works differently |

- Booleans accept only `1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False`.
  Anything else (`yes`, `on`) stops startup.
- Other `S3_<n>_…` variables are ignored with a warning: a typo, or an
  instance after a gap in the numbering.
- `SSE_TYPE=SSE-C` stops startup when `SSE_KEY` is not exactly 32 bytes, an
  instance uses plain HTTP, or `SKIP_SSL_VERIFICATION` is true. For a self-signed
  endpoint, mount its CA and set `AWS_CA_BUNDLE`. Without `SSE_KEY`, ASM starts
  and the roles refuse requests. SSE-C roles have no temporary links.
- s3manager variables apply only when `S3_1_NAME`, `ACCESS_KEY_ID` or `SECRET_ACCESS_KEY`
  is set, or `USE_IAM` is true. `S3MANAGER_COMPAT: "off"` ignores them all.

## 3. What's different

- No bucket creation, deletion or policies. No ZIP download or object versions.
  An SSE-C role reads only objects encrypted with its key.
  See the [comparison](comparisons/s3manager.md).
- s3manager's `/<NAME>/buckets` bookmarks don't exist in ASM.
- Roles from the environment are read-only in **Admin Console → Roles**. Change
  the variables and restart, or remove them and create the role in the UI.
- They are never stored or exported. While the ASM [settings](configuration.md) hold
  a role with the same name, they can't be used until one of the two is renamed.
- Grants bind by role name: keep `S3_<n>_NAME` stable.

## 4. Verify before switching traffic

1. Run ASM on another port next to s3manager.
2. Read the startup log: one `WARNING` per ignored option and
   `s3manager environment: N role(s) from environment: <names>`. A refusal is
   `CRITICAL`, one line per problem, and ASM stops with an error. No secret is logged.
3. Sign in as `admin` and open a known object in each role.
4. Sign in as a non-admin with one role and check the bucket list.
5. Test a temporary link from the recipient's network.
