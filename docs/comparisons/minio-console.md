---
title: "MinIO console alternatives after the admin screens were removed"
description: "The MinIO community console lost its admin screens and minio/minio was archived. What to use for administration and what Another S3 Manager does and does not replace."
---

# MinIO console alternatives

*Sources: [minio/minio discussion #21316](https://github.com/minio/minio/discussions/21316)
and the repositories named below, read 2026-12-12. This page changes fast; verify.*

## What changed

- The community MinIO console lost its administration screens (users, policies and
  similar) in release RELEASE.2025-05-24, leaving mostly an object browser. See the
  discussion above.
- The `minio/minio` repository shows as archived since 2026-04-25.

## Your options

| Need | Option |
| --- | --- |
| Administer MinIO (users, policies, buckets) | `mc admin` from the MinIO client; the AWS CLI for bucket-level S3 calls |
| Keep the old admin UI | A community fork of the old console, e.g. [georgmangold/console](https://github.com/georgmangold/console) (a fork from before the removal; a single maintainer, so judge the risk yourself) |
| A maintained MinIO build | Community forks such as [pgsty/silo](https://github.com/pgsty/silo) (formerly pgsty/minio) |
| Let people browse and move files in buckets | A file browser: ASM, [s3manager](s3manager.md) or [Filestash](filestash.md) |

## Where ASM fits

ASM is **not** a replacement for MinIO administration: it creates no buckets, users
or policies on the storage side. It replaces the *object browser* part: people browse,
upload, move and share, with access governed by ASM roles. ASM is tested against MinIO
in CI (see [providers](../providers.md)), and keeps its own users, so it does not
depend on any console.
