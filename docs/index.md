---
title: "Another S3 Manager | Self-hosted S3 file browser and MCP server"
description: "Give people and AI agents access to selected buckets. Run ASM in Docker, connect storage and decide who can browse, upload or move files."
---

# Another S3 Manager

Another S3 Manager (ASM) lets people browse, preview, upload and share files
in existing S3 buckets. Run one container, connect your storage and grant
access by bucket. Your team can sign in without configuring AWS credentials
on each computer.

[Start with Docker](quick-start.md) · [Connect a bucket](providers.md) ·
[Set up an AI agent](mcp.md)

![ASM file browser showing folders, bulk actions and image previews](assets/hero.png)

## Give a team access

Suppose editors need to upload photos and reviewers only need to read them.
Create two [storage connections](providers.md) to the same bucket, one with
write permissions and one with read-only credentials. ASM calls each connection
a **role**. Grant reviewers only the second role.

- Manage [users and roles](users-roles-permissions.md) locally or configure
  [OpenID Connect sign-in](sso.md).
- [Move or rename files and folders](folders-and-move.md) and track progress.
- Use **Copy URL** to share a temporary download link. Anyone with the link
  can use it while it remains valid.

## Check the limits before deploying

ASM runs as a single instance with SQLite. It has no per-user upload or
delete switches and no folder-level access rules. Disabling deletion still
allows overwrites when the storage credentials permit them.

Use your storage provider's tools to create or delete buckets, edit policies,
manage storage users or configure versioning, lifecycle and encryption.

[Compare alternatives](comparisons/index.md) · [Deployment FAQ](faq.md) ·
[Monitor ASM](observability.md) · [Release notes](changelog.md)
