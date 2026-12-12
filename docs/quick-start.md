---
title: "Quick start: run Another S3 Manager with Docker or Docker Compose"
description: "Run Another S3 Manager in one docker run command or with Docker Compose, log in, add your first storage role and fix the admin password."
---

# Quick start

You need Docker. The image is published for amd64 and arm64.

## Docker

```bash
docker run -d -p 8080:8080 \
  -e JWT_SECRET_KEY=$(openssl rand -base64 32) \
  -e COOKIE_SECURE=false \
  -v s3m-data:/app/data \
  ghcr.io/kruchenburger/another-s3-manager:latest
```

Open <http://localhost:8080> and sign in as `admin` with the password `change_me_pls`.
Change it right away (see [the admin password](#the-admin-password)).

!!! note "COOKIE_SECURE=false is for plain HTTP only"
    The session cookie is marked `Secure` by default, so a browser drops it on
    `http://`. For local testing over HTTP set `COOKIE_SECURE=false`. Behind HTTPS
    leave it at the default.

State (the SQLite database, `config.json`) lives in the `s3m-data` volume. The
container runs as a non-root user (uid 1001). With a host bind mount on Linux, run
`mkdir -p data && sudo chown 1001:1001 data` first.

## Docker Compose

Copy [`docker-compose.example.yml`](https://github.com/kruchenburger/another-s3-manager/blob/main/docker-compose.example.yml)
to your server, set `JWT_SECRET_KEY`, and run:

```bash
docker compose up -d
```

It pulls the published image from GHCR. To pin a version, replace `latest` with a
release tag.

## Add your first storage

1. Open **Admin console → Roles** and create a role. Pick how ASM gets credentials
   (default chain, named profile, assume role, or access keys) and, for non-AWS
   services, an endpoint URL. See [Providers](providers.md).
2. Grant the role to a user under **Admin console → Users**. Admins see every role.
3. Pick the role and bucket in the sidebar and browse.

## The admin password

`ADMIN_PASSWORD` seeds the built-in `admin` user on first boot. Changing the env var
and restarting applies the new value until someone sets the password from the UI or
CLI; after that the database wins. To hand control back to the environment, set
`ADMIN_PASSWORD_FORCE=1` for one restart and then remove it.

Lost the admin password? Reset it from inside the container:

```bash
docker compose exec app python -m another_s3_manager.reset_admin_password
```

## Put it behind something

ASM is an admin tool, not a public service. Brute-force defense is a per-username ban
(three failed attempts, one hour; admins are exempt) and there is no IP rate limit.
For internet exposure, put it behind an authenticated reverse proxy or a tunnel such as
Cloudflare Access, or add a WAF rate limit on `POST /api/login`. Or use
[single sign-on](sso.md).

## Kubernetes

The container works on Kubernetes: mount `config.json` read-only from a ConfigMap,
put `DATA_DIR` on a PVC, pass secrets through env. No Helm chart is published yet.

## Configuration reference

Every environment variable is listed in the
[README](https://github.com/kruchenburger/another-s3-manager#environment-variables).
