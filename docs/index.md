---
title: "Another S3 Manager: self-hosted web UI and MCP server for S3"
description: "Another S3 Manager (ASM) is a self-hosted web UI and MCP server for S3 and S3-compatible storage. Users and roles live in the app, credentials stay on the server."
---

# Another S3 Manager

Another S3 Manager (ASM) is a small, self-hosted web UI for the files inside your
S3 and S3-compatible buckets. It also runs an MCP server so AI agents can browse the
same storage. It is MIT licensed and ships as one container with SQLite.

![ASM file browser with folders, bulk actions and a grid view with image previews](assets/hero.png)

## What it is for

ASM fits when **several people need access to different buckets** and you do not
want to hand out storage keys:

- Storage credentials stay on the server, in *roles*. Users sign in with a password or
  through [single sign-on](sso.md) and never see the keys.
- A user is granted roles, and a role can be limited to a list of buckets.
- Deleting can be switched off for the whole instance or for a single role.
- AI agents connect through [MCP](mcp.md) with a token that belongs to a user.

## What you get

- Table and grid file browser, upload (including drag and drop), download, previews of
  images, video, PDF and text.
- [Folders and move](folders-and-move.md): new folder, move with an optional new name,
  drag and drop, progress tracking.
- Share links (presigned URLs) with a lifetime of up to 7 days.
- [Users, roles and permissions](users-roles-permissions.md), admin console, password policy.
- [OIDC single sign-on](sso.md) with role mapping from ID-token claims.
- [Prometheus metrics](observability.md) and a ready-made Grafana dashboard.

## What it is not

ASM is **not an admin console for the storage itself**. It works with the data inside
buckets. It does not create or delete buckets, edit bucket policies, or manage
versioning, lifecycle, encryption or storage users. Other limits:

- one instance on SQLite (no clustering);
- access control is per bucket: a role cannot be limited to a prefix;
- deletion is switched on or off per instance or per role, not per user.

If that is not what you need, read the [honest comparison with the alternatives](comparisons/index.md).

## Next steps

1. [Quick start](quick-start.md): one `docker run` and you are in the UI.
2. [Connect a provider](providers.md): AWS S3, MinIO and other S3-compatible services.
3. [Set up users and roles](users-roles-permissions.md).
