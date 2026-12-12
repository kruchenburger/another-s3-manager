---
title: "MinIO console alternatives for administration and file access"
description: "Decide whether you need MinIO administration, a console fork, a server fork or a browser for objects in existing buckets."
---

# MinIO console alternatives

The community console lost its administration screens with
`RELEASE.2025-05-24` ([discussion #21316](https://github.com/minio/minio/discussions/21316)).
[minio/minio](https://github.com/minio/minio) is archived since 2026-04-25.

| You need                         | Option                                                                  | Check first                                                         |
| -------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Administration from a terminal   | [mc admin](https://github.com/minio/mc#readme)                          | `minio/mc` is archived since 2026-07-14. Match your server version. |
| A graphical admin interface      | [georgmangold/console](https://github.com/georgmangold/console#readme) | A fork of the old console; its author calls it a personal educational project. |
| Browsing, uploads and [moves](../folders-and-move.md) for users | ASM on the [MinIO API](../providers.md#connect-minio) | ASM has its own accounts. Storage users, policies and buckets stay with the operator. |
| A replacement server             | [PGSTY Silo](https://github.com/pgsty/silo#readme), formerly `pgsty/minio` | A storage migration. Test compatibility and recovery first.      |

Sources checked on 2026-12-12. [All tools compared](index.md).
