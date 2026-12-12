---
title: "From s3manager to ASM in 2 minutes"
description: "Swap the cloudlena/s3manager image for Another S3 Manager and keep your environment block: what each variable does, what changes and how to verify."
---

# From s3manager to ASM in 2 minutes

ASM reads the environment variables of
[cloudlena/s3manager](https://github.com/cloudlena/s3manager) (v0.13.0). Change the
image, keep the `environment:` block, add the lines ASM needs for sign-in, and your S3
accounts appear as ASM roles. Your objects stay in their buckets.

## 1. Swap the image

Before:

```yaml
services:
  s3manager:
    image: cloudlena/s3manager
    ports:
      - "8080:8080"
    environment:
      S3_1_NAME: minio
      S3_1_ENDPOINT: minio:9000
      S3_1_ACCESS_KEY_ID: minioadmin
      S3_1_SECRET_ACCESS_KEY: change-me
      S3_1_USE_SSL: "false"
      ALLOW_DELETE: "false"
```

After:

```yaml
services:
  s3manager:
    image: ghcr.io/kruchenburger/another-s3-manager:latest
    ports:
      - "8080:8080"
    environment:
      S3_1_NAME: minio
      S3_1_ENDPOINT: minio:9000
      S3_1_ACCESS_KEY_ID: minioadmin
      S3_1_SECRET_ACCESS_KEY: change-me
      S3_1_USE_SSL: "false"
      ALLOW_DELETE: "false"
      # Added for ASM:
      ADMIN_PASSWORD: "a-strong-password" # required: ASM has sign-in, s3manager had none
      COOKIE_SECURE: "false" # only if you open ASM over plain http://
    volumes:
      - asm-data:/app/data # users, grants, settings and the generated signing key

volumes:
  asm-data:
```

- `ADMIN_PASSWORD` is required. While s3manager variables are in use, ASM refuses to
  start with the built-in default admin password, and the log names the line to add:
  `ADMIN_PASSWORD: "<a strong password>"`. If the data volume already holds an admin
  password that was set in the web UI or with the reset CLI, `ADMIN_PASSWORD` alone is
  not applied; the log then asks for `ADMIN_PASSWORD_FORCE: "1"` for one restart.
- `JWT_SECRET_KEY` is optional. If it is not set, ASM generates a signing key once into
  `/app/data/jwt_secret` and logs a warning. Keep `/app/data` on a volume, or every
  sign-in ends when the container is recreated. An explicit `JWT_SECRET_KEY` always
  wins, but a placeholder copied from an example file is refused: use a random value.
- `COOKIE_SECURE: "false"` is needed only for plain `http://` on a host other than
  `localhost`. Without it the browser drops the sign-in cookie; the sign-in page shows a
  hint when this happens.

## 2. Sign in

Open ASM and sign in as `admin` with the password you set. Each s3manager instance is a
role in the sidebar. **Admin Console → Roles** shows them with a **From environment**
badge.

Only `admin` exists after the swap, and it sees every role. To give someone else access,
create a user in **Admin Console → Users** and grant the role, or set up
[single sign-on](sso.md). Grants bind by role name, so they survive restarts as long as
`S3_<n>_NAME` stays the same. See [users, roles and permissions](users-roles-permissions.md).

## 3. What each variable does

`<n>` is 1, 2, 3 and so on; instances stop at the first missing `S3_<n>_NAME`. When
`S3_1_NAME` is not set, the unnumbered variables (`ENDPOINT`, `ACCESS_KEY_ID`, …)
define the first instance, named `Default`, and numbering continues from `S3_2_NAME`.

| Variable | What ASM does | Status |
| --- | --- | --- |
| `S3_<n>_NAME` | The role name. Must be unique, without surrounding spaces or commas. | Works |
| `S3_<n>_ENDPOINT` | `host[:port]` of the S3 service; unset or `s3.amazonaws.com` means AWS. A leading `http://` or `https://` is kept. A path, query or user info stops startup. | Works |
| `S3_<n>_REGION` | The role's region. | Works |
| `S3_<n>_ACCESS_KEY_ID` | The role's access key. Required unless `USE_IAM` is true. | Works |
| `S3_<n>_SECRET_ACCESS_KEY` | The role's secret key, kept in memory only: never written to `config.json`, the export, the API or logs. Required unless `USE_IAM` is true. | Works |
| `S3_<n>_USE_IAM` | `true` uses the AWS SDK's default credential chain (environment `AWS_*`, web identity, ECS, EC2 metadata). Unlike s3manager, the chain also reads `AWS_ACCESS_KEY_ID` and profile files first. Keys given alongside are ignored with a warning. | Works differently |
| `S3_<n>_IAM_ENDPOINT` | Ignored, with a warning. Set `AWS_EC2_METADATA_SERVICE_ENDPOINT` instead. | Ignored |
| `S3_<n>_USE_SSL` | `https` or `http` for the endpoint. Must agree with a scheme written in `ENDPOINT`. | Works |
| `S3_<n>_SKIP_SSL_VERIFICATION` | `true` turns certificate checks off for that role, with a startup warning. | Works |
| `S3_<n>_SIGNATURE_TYPE` | `V4` and `V4Streaming` work. `V2` still signs with SigV4 (warning): servers that accept only SigV2 refuse requests. `Anonymous` stops startup: ASM signs every request. | Works differently |
| `S3_<n>_BUCKET_LOOKUP` | `Path` gives path-style URLs, `DNS` virtual-host style, `Auto` path style except for AWS and Google Cloud Storage. | Works |
| `S3_<n>_PUBLIC_URL` | Ignored, with a warning: ASM has no public link templates. The unnumbered `PUBLIC_URL` is also ASM's own address for single sign-on, so a value containing `{key}` stops startup when single sign-on is configured. | Ignored |
| `S3_<n>_PRESIGN_URL` | Ignored, with a warning. Temporary links are signed for the endpoint ASM connects to. | Ignored |
| `S3_<n>_BUCKETS` | Ignored, with a warning. ASM lists the buckets the credentials can see; use `BUCKET_NAME` to restrict. | Ignored |
| `PORT` | Same: the port ASM listens on (default 8080). | Works |
| `ALLOW_DELETE` | `false` blocks deleting on every s3manager role, for everyone including admins: files, folders, moves and MCP deletes. | Works |
| `LIST_RECURSIVE` | Ignored, with a warning. ASM lists one folder level at a time. | Ignored |
| `SHOW_VERSIONS` | Ignored, with a warning. ASM shows current versions only. | Ignored |
| `SHOW_METADATA` | `false` is ignored, with a warning. | Ignored |
| `TZ` | Ignored silently. ASM shows times in your browser's time zone. | Ignored |
| `BUCKET_NAME` | A comma-separated list that limits every s3manager role to those buckets. It is global only: there is no per-instance form, and `S3_<n>_BUCKET_NAME` is ignored with a warning. In ASM this is a real restriction, for the web UI and MCP alike: other buckets can't be opened by URL. | Works differently |
| `SSE_TYPE` | `SSE`, `KMS` or `SSE-C` stops startup: ASM does not encrypt uploads itself. Turn on default encryption on the bucket and remove `SSE_TYPE`. Other values are ignored with a warning. | Stops startup |
| `SSE_KEY` | Stops startup together with `SSE_TYPE`. Alone it is ignored with a warning; its value is never logged. | Stops startup |
| `TIMEOUT` | Ignored, with a warning. S3 calls use a 10 s connect and 30 s read timeout. | Ignored |
| `ROOT_URL` | Stops startup. ASM must be served at the root of a host name; use a separate host name instead of a path prefix. | Stops startup |

Booleans accept exactly `1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False`; an
empty value means the default. Anything else (`yes`, `on`) stops startup and names the
variable. s3manager silently reads such values as `false`, which could turn TLS off.

Any other `S3_<n>_…` variable is ignored with a warning that names it. That covers a
misspelled setting and the variables of an instance that is not read because its
`S3_<n>_NAME` is unset or an earlier number in the sequence is missing.

ASM activates this only when `S3_1_NAME`, `ACCESS_KEY_ID` or `SECRET_ACCESS_KEY` is set,
or `USE_IAM` is true. Common names such as `ENDPOINT`, `REGION`, `PORT` or `TZ` alone
never turn it on.

## 4. What's different

- **Sign-in and users.** ASM always requires sign-in. Only `admin` exists after the
  swap; other people need a user and a grant to the role.
- **No bucket administration.** No creating or deleting buckets, no bucket policies.
- **No ZIP download, object versions or server-side encryption on upload.**
- **Old bookmarks.** s3manager's `/<NAME>/buckets` URLs don't exist in ASM.
- **`BUCKET_NAME` is a restriction**, not just a list filter.
- **`ALLOW_DELETE=false` also blocks moves**, because a [move](folders-and-move.md) is
  copy + delete.
- **Roles from the environment come first** in the role list, ahead of roles stored in
  `config.json`.

The [comparison page](comparisons/s3manager.md) says when s3manager remains the better
tool.

## 5. Editing a role

Roles from environment variables are read-only in the UI. Edit and Delete are disabled
with "Set by environment variables. Change them and restart to edit this role."

- Change the variables and restart the container, or
- remove the variables and create the role in **Admin Console → Roles**; it is then
  stored in `config.json` like any other [role](providers.md).

Saving other settings never removes these roles, never writes them or their secret to
`config.json`, and never drops users' grants to them. A role in `config.json` with the
same name as an environment role stops ASM from applying the config until one is
renamed; the untouched `Default` placeholder of a fresh install gives way automatically.
The configuration export contains file roles only. A read-only `config.json` (a
Kubernetes ConfigMap) works: environment roles live in memory.

## 6. Turning it off

Set `S3MANAGER_COMPAT: "off"` to ignore every s3manager variable, for example when a
container has `ACCESS_KEY_ID` for another reason. Any value other than `auto` (the
default) and `off` stops startup.

## 7. Verify before switching traffic

1. Run ASM on a separate port and keep s3manager available.
2. Read the startup log. Expect one `WARNING` per ignored option and an `INFO` line
   `s3manager environment: N role(s) from environment: <names>`. A refusal is logged as
   `CRITICAL`, one line per problem, and ASM stops with an error before it serves
   anything. No secret value appears in any of these lines.
3. Sign in as `admin` and open a known object in each role.
4. Create a non-admin user, grant one role, and check that only the intended buckets
   appear.
5. Test a temporary link from the recipient's network. If writes are needed, test them
   on a disposable object.
6. Keep a separate tool for bucket creation, deletion and policy editing, then retire
   the old UI.
