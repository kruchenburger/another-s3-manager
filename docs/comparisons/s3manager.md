---
title: "Another S3 Manager vs cloudlena/s3manager"
description: "Compare how the two web interfaces handle sign-in, storage accounts, bucket policies and common download tasks."
---

# ASM vs cloudlena/s3manager

Both interfaces can connect to several S3 accounts and generate temporary
download links. The main question is who should have access to each account.

## When to choose s3manager

For a group of trusted storage operators, s3manager lets you create and
delete buckets, edit policies, inspect versions and metadata, and download
a selection as a ZIP archive.

Configure accounts with numbered environment variables such as `S3_1_NAME`
and `S3_2_NAME`. There is no built-in login. Anyone who reaches the app
can use all configured accounts. The project describes running separate
instances behind an authenticating proxy for different teams.

## When to choose ASM

Use ASM when one deployment needs to show different buckets to different
people. Grant [storage roles](../users-roles-permissions.md) to local
users or map [OIDC claims](../sso.md). You can disable deletion on a role
and issue [MCP tokens](../mcp.md) for agents.

ASM leaves bucket creation, deletion and policy editing to other tools.

## Switching

ASM reads s3manager's environment variables, so an existing compose file works
after changing the image and adding an admin password. The guide
[From s3manager to ASM in 2 minutes](../migrating-from-s3manager.md) lists what
each variable does and what stops startup.

Sources checked on 2026-12-12 include the [s3manager feature list and deployment examples](https://github.com/cloudlena/s3manager#readme)
and [HTTP routes](https://github.com/cloudlena/s3manager/blob/main/main.go).
