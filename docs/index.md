---
title: "Another S3 Manager | Self-hosted S3 file browser and MCP server"
description: "Give people and AI agents access to selected buckets. Run ASM in Docker, connect storage and decide who can browse, upload or move files."
---

# Another S3 Manager

A self-hosted web UI for existing S3 buckets, in one container. Access is
per bucket; users need no AWS credentials.

[Start with Docker](quick-start.md) · [Connect a bucket](providers.md) ·
[Set up an AI agent](mcp.md) · [Compare tools](comparisons/index.md)

![ASM file browser showing folders, bulk actions and image previews](assets/hero.png)

## What it does

- Browse, preview, upload, [move and rename](folders-and-move.md) files.
- **Copy URL** gives a temporary download link. Anyone holding it can use it.
- [Users and roles](users-roles-permissions.md): a role is one storage
  connection with a bucket list. Sign in locally or with [OIDC](sso.md).
- [MCP server](mcp.md) for AI agents, with per-user tokens.
- [Prometheus metrics](observability.md).
- Keep users in SQLite or [use PostgreSQL or MySQL](database.md).
- Keep [settings](configuration.md) in the database, or in a file you manage.
- [Restrict private storage endpoints](endpoint-policy.md).

## What it doesn't

- No bucket creation, policies, versioning or lifecycle. Use your provider's tools.
- No folder-level rules and no per-user upload or delete switches.
- Blocking deletion still allows overwrites.
- One instance on every database engine. No replicas.

[FAQ](faq.md) · [Release notes](changelog.md)
