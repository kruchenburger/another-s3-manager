# Another S3 Manager

Lightweight, self-hosted web UI for managing files across multiple S3-compatible storage providers.

Works with **AWS S3**, **MinIO**, **Cloudflare R2**, **Wasabi**, and any S3-compatible API.

[Read the documentation](https://kruchenburger.github.io/another-s3-manager/) for Docker setup, storage connections, user access, MCP and comparisons with other S3 tools.

<p align="center">
  <a href="https://github.com/kruchenburger/another-s3-manager/releases"><img src="https://img.shields.io/github/v/release/kruchenburger/another-s3-manager?label=release" alt="Latest release"></a>
  <a href="https://github.com/kruchenburger/another-s3-manager/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/kruchenburger/another-s3-manager/ci.yml?branch=main&label=CI" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <img src="docs/assets/hero.png" alt="Another S3 Manager — file browser with folders, bulk actions (copy URLs, move to a folder, delete) and a grid view with folder tiles and live image previews" width="830">
</p>

## Quick Start

```bash
docker run -d -p 8080:8080 \
  -e JWT_SECRET_KEY=$(openssl rand -base64 32) \
  -v s3m-data:/app/data \
  ghcr.io/kruchenburger/another-s3-manager:latest
```

The image is about 59 MB compressed (amd64 and arm64).

Open `http://localhost:8080` and log in with `admin` / `change_me_pls`. Persistent state
(the SQLite database with your settings, and the generated keys) lives in the `s3m-data` named Docker volume — works out
of the box on Linux/macOS/Windows because Docker initializes named volumes with the
image's user ownership (the container runs as non-root `app` / uid 1001).

If you prefer a host-bind mount (`-v $(pwd)/data:/app/data`), on **Linux** you must
`mkdir -p data && sudo chown 1001:1001 data` first or the non-root user can't write.

For a `docker compose` setup see [`docker-compose.example.yml`](docker-compose.example.yml).

## Features

- **Multi-provider** — connect AWS accounts, MinIO, R2, Wasabi in one UI
- **Database** — SQLite by default, optional [PostgreSQL 15+ or MySQL 8.4+](docs/database.md)
- **Multi-account** — switch between roles (default credentials, named profiles, assume role, direct keys)
- **Fast file browser** — table + grid views with image thumbnails; virtualized lists stay smooth in 10k+ object folders
- **Upload & download** — single files, multiple files, or entire folders; drag-and-drop supported
- **Folders** — New folder, Move to… with an optional new name, multi-select and drag-and-drop moves
- **Bulk operations** — multi-select with bulk delete and bulk link copying
- **File preview** — images, video, PDF and text inline (text extensions are admin-configurable)
- **Share links** — presigned URLs with a configurable lifetime, per-link override up to 7 days
- **Encryption per role** — SSE-S3, SSE-KMS or SSE-C on everything ASM writes; SSE-C keys come from environment variables and are never stored
- **Server-side search** — prefix search inside folders too large to load client-side
- **User management** — users are granted roles, and each role can be limited to a list of buckets; configurable password policy, forced first-login password change
- **MCP server** — AI agents (Claude Code, Claude Desktop, VS Code, ChatGPT, Cursor) browse the same storage with the person's roles and buckets; apps connect by signing in through ASM (SSO or password, approved in the browser, read-only by default) or with a personal token for CI
- **Observability** — Prometheus `/metrics` with a ready-made Grafana dashboard, optional structured JSON logs (see [docs/observability.md](docs/observability.md))
- **Security** — JWT in an httpOnly cookie, bcrypt passwords, CSRF protection, per-username ban after failed logins
- **Dark / light theme**

Object storage has no native rename or move, so ASM copies objects and then deletes the originals with progress tracking; very large folders beyond `MOVE_MAX_OBJECTS` are better moved with the AWS CLI.

## Alternatives

Other S3 web UIs, and when each one is the better pick:

- **[cloudlena/s3manager](https://github.com/cloudlena/s3manager).** A small Go app, configured entirely through env vars,
  that handles several S3 accounts at once, and also creates and deletes buckets, edits bucket policies and shows
  object versions. It has no login:
  everyone who can reach it sees every account. If you are the only user, it is simpler and lighter than ASM.
- **[Filestash](https://github.com/mickael-kerjean/filestash).** A file manager for many backends (S3, SFTP, WebDAV, FTP
  and more) with pluggable authentication (LDAP, proxy passthrough and more) and plugins. Pick it if S3 is one of several things you need to browse.
- **`mc admin`, the AWS CLI, or a fork of the old MinIO console** (the community console no longer has admin
  screens). For administering the storage itself: buckets, policies, versioning,
  lifecycle, storage users. ASM does none of that.
- **Desktop clients** (Cyberduck, S3 Browser, rclone). Great for one person with their own keys. They can't give
  another person access to one bucket without handing over keys.

ASM is for the case where several people need access to different buckets: users and roles live in the app,
credentials stay on the server, and AI agents connect through MCP with the token owner's roles and buckets.

**What ASM is not:** an admin console. It works with the data inside buckets (browse, upload, move, share) and does
no bucket administration: no creating or deleting buckets, no policies, versioning, lifecycle or encryption settings.
Other limits: one instance per database, on any engine, and a ~69 MB image. Access control is per bucket: a role cannot be limited
to a prefix, and deletion is switched on or off per instance or per role, not per user.

## Configuration

Coming from [cloudlena/s3manager](https://github.com/cloudlena/s3manager)? Keep your environment: its `S3_1_…`
variables become read-only roles. See [From s3manager to ASM in 2 minutes](https://kruchenburger.github.io/another-s3-manager/migrating-from-s3manager/).

Configure roles through the web UI (**Admin console → Roles**; global settings live under
**Admin console → Settings**) or with `asm config`. Settings live in the database; a
`config.json` mounted read-only, such as a ConfigMap, stays in charge instead.
[Configuration](docs/configuration.md) explains both, the upgrade from 1.x, and the key
you must back up.

Roles in a settings file look like this:

```json
{
  "roles": [
    {
      "name": "AWS Production",
      "type": "assume_role",
      "role_arn": "arn:aws:iam::123456789012:role/S3Access"
    },
    {
      "name": "Dev Account",
      "type": "credentials",
      "access_key_id": "AKIA...",
      "secret_access_key": "..."
    },
    {
      "name": "Local MinIO",
      "type": "s3_compatible",
      "access_key_id": "minioadmin",
      "secret_access_key": "minioadmin",
      "endpoint_url": "http://minio:9000",
      "path_style": true
    }
  ]
}
```

Role types: `default`, `profile`, `assume_role`, `credentials`, `s3_compatible`. Any role can include `endpoint_url`, `use_ssl`, `verify_ssl`, `path_style` for S3-compatible services.

Any role may set `"allow_delete": false` to block deleting files and folders
through ASM, including moves and cleanup of partial copies. It defaults to
`true` when absent and applies to everyone using the role, including admins.
The instance-wide `DISABLE_DELETION` / `disable_deletion` gate still wins.
This permission does not prevent uploading or copying over an existing key.
Omitting the field when saving an existing role preserves its current value.

### Upload limits

The maximum upload size is the admin-editable `max_file_size` setting
(Settings → General), falling back to the `MAX_FILE_SIZE` env var (default
100 MB). Uploads are guarded **before the request body is read**:

| Status | Meaning                                                     |
| ------ | ----------------------------------------------------------- |
| `401`  | No or invalid session — the body is never received          |
| `411`  | Missing `Content-Length` (chunked uploads are not accepted) |
| `413`  | Declared or actual size exceeds `max_file_size`             |

Uploads stream to S3 via managed multipart, so files larger than 5 GB are
supported up to `max_file_size` (S3's per-object maximum is 5 TB). The MCP
`upload_file` tool uses a separate base64 path and keeps a 5 GB ceiling.

Every other request body (JSON and form routes, sign-in included) is capped at
1 MiB before the route reads it and answers `413` above that; a declared
`Content-Length` above the cap is refused without reading the body.

## Environment Variables

| Variable                          | Description                                                                                                                                                      | Default              |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| `JWT_SECRET_KEY`                  | Secret for JWT tokens. If unset, one is generated once into `<DATA_DIR>/jwt_secret` (keep `DATA_DIR` on a persistent volume)                                     | generated            |
| `ADMIN_PASSWORD`                  | Admin password — seeds the admin on first boot and re-applies on change, until the password is set from the UI or CLI (see [Authentication](#authentication))    | `change_me_pls`      |
| `ADMIN_PASSWORD_FORCE`            | One-shot override: `1`/`true`/`yes` makes the next start apply `ADMIN_PASSWORD` even over a UI- or CLI-set password. Remove it afterwards                        | unset                |
| `PORT`                            | Server port                                                                                                                                                      | `8080`               |
| `AWS_REGION`                      | Default AWS region                                                                                                                                               | from env             |
| `DATA_DIR`                        | Persistent directory for the SQLite database and the generated signing and configuration keys. Needed with a server database too                                 | `/app/data`          |
| `ASM_CONFIG_MODE`                 | Where [settings](docs/configuration.md) live: `auto`, `database` or `managed`                                                                                    | `auto`               |
| `S3_FILE_MANAGER_CONFIG`          | Settings file: imported once at the first start, or followed in managed mode                                                                                     | `/app/data/config.json` |
| `ASM_CONFIG_KEY_FILE`             | File with the [key](docs/configuration.md#the-configuration-key) that encrypts stored credentials. Wins over `ASM_CONFIG_KEY`                                    | unset                |
| `ASM_CONFIG_KEY`                  | The key itself. With neither set, one is generated into `<DATA_DIR>/config.key`. Back it up                                                                      | generated            |
| `DATABASE_URL`                    | [Database URL](docs/database.md). Unset or empty uses SQLite at `<DATA_DIR>/another_s3_manager.db`                                                               | unset                |
| `DATABASE_URL_FILE`               | File containing the URL. Takes precedence over `DATABASE_URL`. Empty or unreadable files stop startup                                                            | unset                |
| `ASM_DB_MIGRATE_ON_START`         | `true` creates or upgrades the schema. `false` requires an up-to-date database at startup                                                                        | `true`               |
| `ASM_ALLOWED_STORAGE_ORIGINS`     | Private storage origins that roles may use, comma-separated, or `none`. [Unset](docs/endpoint-policy.md): none on a new installation, any on an upgraded one     | unset                |
| `MAX_FILE_SIZE`                   | Max upload size in bytes                                                                                                                                         | `104857600` (100 MB) |
| `DISABLE_DELETION`                | Disable delete operations                                                                                                                                        | `false`              |
| `COOKIE_SECURE`                   | Auth cookie `Secure` flag — set to `false` for local HTTP, `true` for HTTPS prod                                                                                 | `true`               |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | Session lifetime in minutes                                                                                                                                      | `180`                |
| `PRESIGNED_URL_DEFAULT_TTL`       | Default share-link lifetime in seconds                                                                                                                           | `3600`               |
| `PRESIGNED_URL_MAX_TTL`           | Max share-link lifetime in seconds (7-day SigV4 ceiling)                                                                                                         | `604800`             |
| `ENABLE_LAZY_LOADING`             | Lazy loading for large file lists                                                                                                                                | `true`               |
| `LOG_FORMAT`                      | Log output: `text` or `json` (for log aggregators)                                                                                                               | `text`               |
| `ACCESS_LOG_EXCLUDE_PATHS`        | Comma-separated paths whose successful (status < 400) access logs are dropped — silences health-check / uptime-monitor / Prometheus-scrape noise. Empty logs all | `/,/health,/metrics` |
| `METRICS_PASSWORD`                | Basic-auth password for `/metrics` (endpoint is open if unset)                                                                                                   | —                    |
| `S3MANAGER_COMPAT`                | `auto`: cloudlena/s3manager variables (`S3_1_NAME`, `ACCESS_KEY_ID`, …) become read-only roles when present; `off` ignores them                                  | `auto`               |
| `BASE_PATH`                       | Path prefix to serve under behind a reverse proxy (`/s3`); see [below](#behind-a-reverse-proxy-under-a-path). s3manager's `ROOT_URL` is an alias                 | unset (root)         |

### Optional OpenID Connect configuration

See [SSO setup and smoke stand](docs/sso.md) for Keycloak-first setup,
Authentik, recovery and the isolated no-build release smoke profile.

OIDC is opt-in: set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and the canonical origin
`PUBLIC_URL` (no query or fragment; with `BASE_PATH` it must end with that path,
e.g. `https://host/s3`). The callback is
`PUBLIC_URL/api/auth/oidc/callback`; request Host/forwarded headers are never used.
`OIDC_CLIENT_SECRET_FILE` takes precedence over `OIDC_CLIENT_SECRET`, and an
unreadable secret file fails validation. Secrets belong only in environment/files.
HTTPS requires `COOKIE_SECURE=true`. Development HTTP requires the explicit
`OIDC_ALLOW_INSECURE_HTTP=true` flag.

`OIDC_ALLOWED_PRIVATE_ORIGINS` is an optional comma-separated list of exact
scheme/host/effective-port origins, without paths, userinfo or wildcards. Private
IdPs need this permission even in HTTP development mode. Discovery, JWKS and
code exchange use verified TLS, no redirects/proxy environment, validated DNS
and pinned connections, a 5-second timeout and a 1 MiB streamed response cap.

The policy is part of the [settings](docs/configuration.md), under `auth`. Change it with
`asm config apply` or in a managed file; an invalid policy is refused.
The admin UI displays SSO settings read-only and never exports environment secrets.

```json
{
  "auth": {
    "local_login": "all",
    "oidc": {
      "display_name": "Company SSO",
      "scopes": ["openid", "profile", "email"],
      "username_claim": "preferred_username",
      "groups_claim": "groups",
      "session_max_minutes": null,
      "role_mapping": {
        "mode": "sync",
        "require_match": true,
        "rules": [
          {
            "claim": "groups",
            "value": "/team/data",
            "roles": ["existing-s3-role"]
          }
        ]
      }
    }
  }
}
```

`LOCAL_LOGIN=all|admins|off` overrides `auth.local_login` (default `all`). An IdP
outage never re-enables local login; `off` without configured OIDC is invalid.
Session lifetime is a strict integer 1–10080 minutes, default effective 180;
`null` inherits `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` within the same bounds.
Mapping matches literal ID-token claims; `/team/data` is different from `data`.
Rules may only name claims the IdP controls: `sub`, `email`, `hd`, `groups`,
`roles`, `realm_access.roles`, `resource_access.<client>.roles`, or exactly the
claim set in `groups_claim` (how a custom group claim such as `cognito:groups`
is allowed). Any other claim, e.g. `preferred_username`, `name` or a custom
attribute the user may edit, is refused at config load with the rule index
(zero-based) and the claim. `groups_claim` cannot name a user-editable profile
claim (`name`, `preferred_username`, `email`, `upn`, …). `email` and `hd` rules
also need `email_verified: true`.
No effective mapping match denies login in both modes. `sync` replaces grants at
accepted login; `initial` preserves existing manual grants but still checks
eligibility. A mode switch applies per account at its next accepted SSO login.
Applied-sync access, including MCP tokens, expires exactly seven days after that
login; config changes, PAT use and Enable do not renew it. There is no freshness
override or background IdP synchronization. UserInfo and RP logout are unsupported.

## Authentication

Login issues an `httpOnly + Secure + SameSite=Strict` cookie carrying a JWT.
The cookie is **not accessible to JavaScript** (XSS-safe). CSRF protection
via `X-CSRF-Token` header on mutating requests; the CSRF token comes from
`/api/me` after login.

Sign-in and sign-out (`POST /api/login`, `POST /api/logout`) are accepted only
from ASM's own pages, so another site can't sign a visitor into an attacker's
account or out of their own (403 `CROSS_SITE_REQUEST` otherwise):

- When the browser sends `Sec-Fetch-Site` (every current browser does), only
  `same-origin` (or `none`) passes.
- Otherwise `Origin`, or `Referer` without it, must be this host (the `Host`
  header, `http` or `https`) or the origin of `PUBLIC_URL`. Set `PUBLIC_URL` if
  your reverse proxy rewrites `Host` and you support browsers without
  `Sec-Fetch-Site`. `Origin: null` counts as no origin (the sign-in page sends
  `Referrer-Policy: no-referrer`, which makes browsers post `Origin: null`).
- A request with none of these headers (curl, scripts, a proxy that strips all
  three) is accepted. The base path plays no part: an origin has no path. SSO is
  unaffected (its start and callback are `GET` navigations).

An account whose password an admin set with "Require password change" can only
read its profile (`GET /api/me`), change its password and sign out until it
does. Every other web request answers 403 `PASSWORD_CHANGE_REQUIRED`, and its
MCP tokens are refused with the same code; they work again, unrevoked, once the
password is changed.

For local HTTP development, set `COOKIE_SECURE=false` or the browser will
silently drop the cookie (Secure flag requires HTTPS).

### Admin password

The built-in `admin` user is created on first startup with the password from `ADMIN_PASSWORD`
(default `change_me_pls` — change it).

- **Change `ADMIN_PASSWORD` and restart** and the new value is applied. Rotation works.
- **Change the password in the web UI** (or with the reset CLI below) and the database wins from
  then on: `ADMIN_PASSWORD` will not silently revert a password you chose yourself. To hand
  management back to the environment, set `ADMIN_PASSWORD_FORCE=1` alongside `ADMIN_PASSWORD` for
  one restart, then remove it — while it is set, the environment overrides the UI on every boot.

The app tells you which of these is in effect at startup, so if `ADMIN_PASSWORD` isn't doing what
you expect, the logs say why and what to do about it.

#### Lost the admin password?

Reset it from inside the container:

    # Interactive — hidden prompt, asked twice (keeps it out of your shell history):
    docker compose exec app python -m another_s3_manager.reset_admin_password

    # Non-interactive (scripts / CI) — note the -T and --yes:
    docker compose exec -T app python -m another_s3_manager.reset_admin_password 'NewPassword1' --yes

It enforces the same password policy as the UI and recreates the `admin` user if it was deleted.
The reset also revokes that account's personal MCP tokens.

### Brute-force defense

Failed logins for non-admin accounts are tracked per username: **3 failed
attempts within 1 hour → account is banned for 1 hour**. Admins are exempt
(the `admin` username is predictable, and a drive-by attacker could otherwise
lock the only admin out of the system).

A banned account gets the same answer as a wrong password (401 "Incorrect
username or password"), so the sign-in page can't be used to find out which
usernames exist. Admins see active bans under Admin → Bans, and the server log
records each refused attempt.

There is **no application-level IP rate limit** — for production exposure,
put the app behind a reverse proxy that handles rate-limiting and (optionally)
SSO. See [Production deployment](#production-deployment) below.

## Production deployment

This app is an admin tool, not a public SaaS. The recommended deployment is
**behind an authenticated reverse proxy**:

- **Cloudflare Tunnel + Access** — zero-trust SSO (Google, GitHub, email magic
  link) gates `/login` before the request reaches the app. The login form is
  invisible to unauthenticated visitors. Free tier covers small teams.
- **nginx / Traefik / Caddy with basic-auth or OIDC** — same idea, self-hosted.
- **Cloudflare WAF rule** — if you cannot put SSO in front, add a WAF rule
  rate-limiting `POST /api/login` at the edge (e.g. 10/minute per IP).

For self-hosting on a single machine without external traffic, bind to
`127.0.0.1` and use SSH tunnels or a local-only reverse proxy.

### Behind a reverse proxy under a path

Set `BASE_PATH=/s3` to serve ASM at `https://host/s3/`. The proxy may strip the
prefix (nginx `location /s3/ { proxy_pass http://asm:8080/; }`, Traefik StripPrefix,
Caddy `handle_path`) or keep it (`proxy_pass http://asm:8080;`, Caddy `handle`,
an ingress without rewrite); ASM accepts both. MCP clients use `https://host/s3/mcp/`;
`/s3/health` and `/s3/metrics` answer too. With SSO, set `PUBLIC_URL=https://host/s3`.
s3manager's `ROOT_URL` works the same way while its variables are in use. The prefix may
not start with a path ASM serves itself (`api`, `mcp`, `health`, `login`, `admin`, …).
Open ASM through the proxy: on its own port the page loads assets from the prefix.
Instances on one host name keep separate sessions (cookie names carry a suffix), but
a path is not a security boundary: use separate host names across trust domains.
FastAPI's `/docs` page does not load its schema under a prefix.

## Storage

User accounts, grants, bans, tokens and SSO identities live in SQLite by
default (`<DATA_DIR>/another_s3_manager.db`). SQLite alone imports legacy
`users.json` and `bans.json` files and renames them to `*.migrated.bak`.

Roles and settings live in the same database, with storage credentials encrypted, or in
a file you manage: [Configuration](docs/configuration.md). Before you upgrade to 2.0, read
[Upgrade from 1.x](docs/configuration.md#upgrade-from-1x). Back up the
[key with the database](docs/database.md#backups).

ASM manages the schema at startup by default. `asm db status` reports the
current revision. To move existing users to PostgreSQL or MySQL, follow the
[copy and recovery instructions](docs/database.md#move-from-sqlite). Run
`asm db copy` with ASM stopped. MariaDB is unsupported.

**Upgrading from v0.1.x?** The upgrade is seamless (same volume, same env),
with one caveat: the container now runs as a non-root user, so a data volume
created by v0.1.x needs a one-time ownership fix. See the upgrade note in
[CHANGELOG.md](CHANGELOG.md).

## Docker Compose

Choose a base file.

- [`docker-compose.yml`](docker-compose.yml) — local dev. Builds the image from source,
  bind-mounts `./data` for persistence.
- [`docker-compose.example.yml`](docker-compose.example.yml) — self-host template. Pulls a
  published image from GHCR. Copy this onto a server, set `JWT_SECRET_KEY`, run.

To add a database service, [prepare the secrets](docs/database.md#set-up-compose)
and use either the [PostgreSQL](docker/docker-compose.postgres.yml) or
[MySQL](docker/docker-compose.mysql.yml) overlay.

For per-developer overrides (mounting `~/.aws` for SSO profiles, custom volumes, etc.)
copy [`docker-compose.override.example.yml`](docker-compose.override.example.yml) to
`docker-compose.override.yml` (gitignored, auto-loaded by compose).

## Kubernetes

Run one replica and mount a PVC at `DATA_DIR`. Settings can stay in a read-only
[ConfigMap](docs/configuration.md#kubernetes). For a server database, [mount the URL as a Secret](docs/database.md#kubernetes).
No Helm chart is published yet.

## Development

```bash
uv sync --all-extras     # install dependencies (including dev: ruff, pytest, moto)
uv run pytest --cov      # run tests
uv run ruff check .      # lint
uv run ruff format .     # format
```

Local server (no Docker):

```bash
JWT_SECRET_KEY=dev-secret uv run python -m another_s3_manager.main
# Persists the SQLite database and the generated keys under ./data (per .env.example)
```

**Accessibility:** see [`docs/accessibility.md`](docs/accessibility.md) for the
WCAG 2.1 AA baseline (axe-core via Playwright) and how to run the a11y spec
locally.

See [`docs/testing-backends.md`](docs/testing-backends.md) for the MinIO vs ministack (AWS-native assume_role / credentials) test backends.

## IAM Policy

Minimum permissions for full functionality:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET"
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:PutObject",
        "s3:DeleteObject"
      ],
      "Resource": "arn:aws:s3:::YOUR-BUCKET/*"
    }
  ]
}
```

What each action powers:

- `s3:ListBucket` (on the bucket ARN) — browsing files.
- `s3:GetObjectVersion` (optional) — lets MCP moves on versioned buckets copy the exact source version; without it they fall back to an unpinned copy guarded by the source ETag.
- `s3:GetObject` — download / preview, object metadata, presigned share links, and the **source** of a copy/move.
- `s3:PutObject` — upload, and the **destination** of a copy/move.
- `s3:DeleteObject` — delete, and the source-removal half of a move/rename.

For a **read-only** deployment (or read-only MCP tokens), `s3:ListBucket` + `s3:GetObject` alone are enough.

Add `s3:ListAllMyBuckets` on `*` if you don't want to manually specify allowed buckets per role.

## MCP server (for AI agents)

another-s3-manager exposes an MCP (Model Context Protocol) server at `/mcp`,
allowing AI agents (Claude Desktop, Cursor, Codex) to interact with your S3
storage using the same roles and bucket access as the token's owner in the web UI.

Quick start with sign-in: set the environment variables `PUBLIC_URL` and
`MCP_OAUTH_ENABLED=true`, add `https://your-asm/mcp` to the app and approve it in the
browser. Quick start with a token: log in → User menu → MCP tokens → create.
Copy the plaintext token once, paste into your AI agent's MCP config.

See [docs/mcp-setup.md](docs/mcp-setup.md) for client-specific configurations
and security best practices.

## License

[MIT](LICENSE)
