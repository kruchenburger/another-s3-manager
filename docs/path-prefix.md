---
title: "Serve ASM under a path prefix behind a reverse proxy"
description: "Run Another S3 Manager at https://host/teamx/ with BASE_PATH or s3manager's ROOT_URL: nginx examples, single sign-on, MCP and cookies."
---

# Serving under a path prefix

Set `BASE_PATH=/teamx` to serve ASM at `https://host/teamx/`. The web UI, API,
`/mcp`, `/health`, `/metrics` and the OIDC callback all move under the prefix.
The proxy may strip the prefix or keep it; ASM accepts both.

## nginx

The proxy keeps the prefix (no trailing slash in `proxy_pass`):

```nginx
location /teamx/ {
    proxy_pass http://asm-teamx:8080;
}
```

The proxy strips it (trailing slash):

```nginx
location /teamx/ {
    proxy_pass http://asm-teamx:8080/;
}
```

Either way:

```yaml
environment:
  BASE_PATH: /teamx
```

Traefik StripPrefix and Caddy `handle_path` strip the prefix. Caddy `handle`
and a Kubernetes ingress without a rewrite keep it.

## `ROOT_URL` from s3manager

`ROOT_URL: teamx` sets the same prefix, so an s3manager setup keeps working
unchanged. ASM reads it only while it reads
[s3manager variables](migrating-from-s3manager.md); other software uses that
name for a full URL. `BASE_PATH` and `ROOT_URL` set to different values stop
startup.

## What to know

- Open ASM through the proxy, at the prefix. Opened at `/` on its own port,
  the app shows no page: its router expects the prefix in the address.
- MCP clients connect to `https://host/teamx/mcp/`.
- `/teamx/health` and `/teamx/metrics` answer. The container health check
  still uses `/health`.
- FastAPI's `/teamx/docs` page loads but can't fetch its schema. The UI does
  not use it.

## Single sign-on and MCP apps

`PUBLIC_URL` must include the prefix: `PUBLIC_URL=https://host/teamx`.
Register `https://host/teamx/api/auth/oidc/callback` at the identity provider.
When the two disagree, ASM refuses to start and prints the URL to register.
See [single sign-on](sso.md).

With [MCP app sign-in](mcp.md#sign-in-through-asm-oauth) on, apps look for two
documents at the **host root**, outside the prefix. Route them to the instance
unchanged (ASM logs both paths at startup):

```nginx
location = /.well-known/oauth-authorization-server/teamx {
    proxy_pass http://asm-teamx:8080;
}
location = /.well-known/oauth-protected-resource/teamx/mcp {
    proxy_pass http://asm-teamx:8080;
}
```

Each instance answers only for its own prefix, so several instances on one
host name each get their own pair.

## Allowed prefixes

- One or more segments of letters, digits and `. _ ~ -`. Empty, `.` and `..`
  segments are refused.
- At most 256 characters, the leading `/` included.
- The first segment can't be a path ASM serves itself: `api`, `mcp`,
  `health`, `metrics`, `assets`, `favicon.ico`, `docs`, `redoc`,
  `openapi.json`, `login`, `r`, `admin`, `change-password`, `api-tokens`,
  `oauth`, `.well-known`.
  Letter case is ignored: `/API` is refused too.
- An invalid prefix stops startup, and the log names the variable.

## Several instances on one host name

Under a prefix ASM adds a suffix to its cookie names, so `/teamx/` and
`/teamy/` keep separate sign-ins. Without a prefix the names are unchanged.

<!-- prettier-ignore -->
!!! warning "A path is not a security boundary"
    Apps on one host name share an origin. Use separate host names when the
    instances belong to different trust domains.
