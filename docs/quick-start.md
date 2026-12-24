---
title: "Run Another S3 Manager with Docker or Compose"
description: "Start a local instance, sign in as admin, connect an existing bucket and check access with a second account."
---

# Quick start

## Docker

```bash
read -rsp 'New admin password: ' ADMIN_PASSWORD && echo
docker run -d --name asm -p 127.0.0.1:8080:8080 \
  -e ADMIN_PASSWORD="${ADMIN_PASSWORD:?Enter a nonempty password}" \
  -e COOKIE_SECURE=false \
  -v asm-data:/app/data \
  ghcr.io/kruchenburger/another-s3-manager:latest
unset ADMIN_PASSWORD
```

The volume holds the default SQLite database with your settings, and the generated
signing and configuration keys. Keep it when you replace the container.

## Docker Compose

1. Save the [self-hosting template](https://github.com/kruchenburger/another-s3-manager/blob/main/docker-compose.example.yml)
   as `docker-compose.yml`. Keep it out of version control.
2. Replace both placeholders: `JWT_SECRET_KEY` with the output of
   `openssl rand -hex 32`, `ADMIN_PASSWORD` with a strong password.
3. For local HTTP, map the port as `"127.0.0.1:8080:8080"` and add
   `COOKIE_SECURE: "false"`.
4. Run `docker compose up -d`.

For [PostgreSQL or MySQL](database.md), configure the database before
step 4. If you already have SQLite users, follow the
[copy procedure](database.md#move-from-sqlite) before switching.

## First connection

1. Open <http://127.0.0.1:8080> and sign in as `admin`.
2. In **Admin Console → Roles**, [add a connection](providers.md) limited to
   one test bucket.
3. Pick the role and bucket in the sidebar and open a known file.
4. In **Admin Console → Users**, grant the role to a non-admin user. Sign in
   as that user and check the bucket list. Admins see every role.

**Storage on a private address**, such as MinIO in the same Compose project, is refused
until you allow it: set `ASM_ALLOWED_STORAGE_ORIGINS` to its origin, for example
`http://minio:9000`, and recreate the container. See the
[storage endpoint policy](endpoint-policy.md).

To change settings from the command line or keep them in a file, see
[Configuration](configuration.md).

## The admin password

- `ADMIN_PASSWORD` seeds `admin` and is reapplied on restart until you change
  the password in the UI or CLI.
- Reset: `docker exec -it asm python -m another_s3_manager.reset_admin_password`
  (Compose: `docker compose exec app …`). A reset revokes the account's
  [personal MCP tokens](mcp.md#passwords-and-personal-tokens).
- OIDC accounts: see [SSO recovery](sso.md).

<!-- prettier-ignore -->
!!! warning "Before allowing remote access"
    Use HTTPS, restore `COOKIE_SECURE=true` and close direct access to the
    port. Add authentication and rate limits at your reverse proxy: admins
    are exempt from ASM's username bans.

See [production deployment](https://github.com/kruchenburger/another-s3-manager#production-deployment)
and [backups](faq.md#how-do-i-back-up-asm).
