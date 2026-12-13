---
title: "Another S3 Manager vs cloudlena/s3manager"
description: "A feature matrix for the two web interfaces: sign-in, bucket access, bucket administration and downloads."
---

# ASM vs cloudlena/s3manager

Checked on 2026-12-12 against s3manager v0.13.0.

| Capability                   | ASM | s3manager     |
| ---------------------------- | --- | ------------- |
| Sign-in and users            | ✓   | ✗             |
| Buckets per user             | ✓   | ✗             |
| SSO (OIDC)                   | ✓   | ✗             |
| Block deletion               | ✓ instance and per role | ✓ instance |
| MCP for AI agents            | ✓   | ✗             |
| Move and rename              | ✓   | ✗             |
| Prometheus metrics           | ✓   | ✗             |
| Several S3 accounts          | ✓   | ✓             |
| Temporary download links     | ✓   | ✓             |
| Encrypt uploads (SSE)        | ✓ per role | ✓ instance |
| Serve under a path prefix    | ✓   | ✓             |
| Create and delete buckets    | ✗   | ✓             |
| Edit bucket policies         | ✗   | ✓             |
| ZIP download of a selection  | ✗   | ✓             |
| Object versions              | ✗   | ✓             |
| Public buckets without keys  | ✗   | ✓             |
| License                      | MIT | Apache-2.0    |

## Choose s3manager

For a group of trusted storage operators. It has no login: anyone who reaches
the app can use every configured account. Its `BUCKET_NAME` filters the list
and is not an access restriction. Put it behind an authenticating proxy.

## Choose ASM

When one deployment shows different buckets to different people. Grant
[storage roles](../users-roles-permissions.md) to local users or map
[OIDC claims](../sso.md), and issue [MCP tokens](../mcp.md) for agents.

## Switching

ASM reads s3manager's environment variables. Change the image and add an admin
password: [From s3manager to ASM in 2 minutes](../migrating-from-s3manager.md).

Sources: [s3manager README](https://github.com/cloudlena/s3manager#readme)
and [HTTP routes](https://github.com/cloudlena/s3manager/blob/main/main.go).
