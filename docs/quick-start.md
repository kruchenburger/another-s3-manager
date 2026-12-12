---
title: "Run Another S3 Manager with Docker or Compose"
description: "Start a local instance, sign in as admin, connect an existing bucket and check access with a second account."
---

# Quick start

Choose one method below. Both use the published image and a persistent
volume for the SQLite database and configuration. You can sign in before
connecting storage.

## Docker

In Bash, enter a new admin password when prompted. Save it in your password
manager. The command needs OpenSSL and a free local port 8080.

```bash
read -rsp 'New admin password: ' ADMIN_PASSWORD && echo
docker run -d --name asm -p 127.0.0.1:8080:8080 \
  -e JWT_SECRET_KEY="$(openssl rand -hex 32)" \
  -e ADMIN_PASSWORD="${ADMIN_PASSWORD:?Enter a nonempty password}" \
  -e COOKIE_SECURE=false \
  -v asm-data:/app/data \
  ghcr.io/kruchenburger/another-s3-manager:latest
unset ADMIN_PASSWORD
```

Keep the volume when replacing the container. This example generates a
new signing key on creation. Recreating it with a different key invalidates
existing web sessions. For ongoing use, supply a persistent secret instead.

## Docker Compose

1. Save the [self-hosting template](https://github.com/kruchenburger/another-s3-manager/blob/main/docker-compose.example.yml)
   as `docker-compose.yml` in a private directory.
2. Replace both placeholders under `environment`. Use a fresh value from
   `openssl rand -hex 32` for `JWT_SECRET_KEY` and a different strong password
   for `ADMIN_PASSWORD`. Keep the file out of version control.
3. For this local HTTP example, change the port mapping to
   `"127.0.0.1:8080:8080"` and add `COOKIE_SECURE: "false"` under `environment`.
4. In that directory, run `docker compose up -d`.

## Check the first connection

1. Open <http://127.0.0.1:8080> and sign in as `admin` with the password you set.
2. Open **Admin Console → Roles** and [add a connection](providers.md).
   Limit it to one existing test bucket.
3. Select the role and bucket in the sidebar. Open a file you know is there.
4. Under **Admin Console → Users**, grant a non-admin user that role.
   Sign in as that user in a separate browser profile and check which buckets
   appear. Admins see every role.

## The admin password

On a fresh volume, `ADMIN_PASSWORD` seeds the local `admin` account. ASM
reapplies it on startup while the environment manages the password. Once
you set the password through the UI or CLI, ordinary restarts preserve it.

To reset the local admin password interactively, run
`docker exec -it asm python -m another_s3_manager.reset_admin_password`.
For Compose, use `docker compose exec app python -m another_s3_manager.reset_admin_password`.
For an OIDC account, follow the [SSO recovery instructions](sso.md).

<!-- prettier-ignore -->
!!! warning "Before allowing remote access"
    Use HTTPS, restore `COOKIE_SECURE=true` and restrict direct access to
    the application port. Configure authentication and login rate limits
    at your reverse proxy. Admins are exempt from ASM's username bans.

See [production deployment](https://github.com/kruchenburger/another-s3-manager#production-deployment)
and [backups](faq.md#how-do-i-back-up-asm).
