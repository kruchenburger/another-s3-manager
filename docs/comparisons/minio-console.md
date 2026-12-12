---
title: "MinIO console alternatives for administration and file access"
description: "Decide whether you need MinIO administration, a console fork, a server fork or a browser for objects in existing buckets."
---

# MinIO console alternatives

The community console lost its administration screens with
`RELEASE.2025-05-24`, as reported in [MinIO discussion #21316](https://github.com/minio/minio/discussions/21316).
GitHub marks [minio/minio](https://github.com/minio/minio) as archived
since 2026-04-25.

## Keep the existing server

- For MinIO administration from a terminal, evaluate
  [mc admin](https://github.com/minio/mc#readme) against your server version.
  GitHub marks `minio/mc` as archived since 2026-07-14.
- For a graphical admin interface, [georgmangold/console](https://github.com/georgmangold/console#readme)
  forks the older console. Its author describes it as a personal educational
  project. Review maintenance and compatibility before granting it admin access.
- For users who need to browse, upload and [move objects](../folders-and-move.md),
  connect ASM to the [MinIO API](../providers.md#connect-minio).
  ASM has its own accounts and leaves storage users, policies and bucket
  management to the operator.

## Evaluate a server replacement

[PGSTY Silo](https://github.com/pgsty/silo#readme), formerly `pgsty/minio`,
forks the storage server and includes a web console. Treat adoption as
a storage migration. Check compatibility and recovery procedures before
changing the server that holds your data.

Linked sources checked on 2026-12-12. [Compare other clients](index.md).
