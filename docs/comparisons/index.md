---
title: "Which S3 tool fits your team?"
description: "Compare browser access, bucket administration, multiple storage protocols and scripted transfers before choosing an S3 client."
---

# Choose an S3 tool

Start with the task you want to delegate. A colleague downloading reports
needs different access from an operator changing bucket policies.

| Task                                                                | Start here                                                 |
| ------------------------------------------------------------------- | ---------------------------------------------------------- |
| Give team members different buckets through one sign-in page        | [ASM roles and permissions](../users-roles-permissions.md) |
| Create buckets and edit policies in a browser for trusted operators | [cloudlena/s3manager](s3manager.md)                        |
| Browse S3 and an SFTP server through one interface                  | [Filestash](filestash.md)                                  |
| Manage a MinIO server or evaluate a replacement console             | [MinIO options](minio-console.md)                          |
| Repeat a large transfer on a schedule                               | [mc and AWS CLI](cli.md)                                   |

For AI agents, compare [ASM's per-user MCP tokens](../mcp.md) with
Filestash's gateway. Check which data each agent can read and whether it
can create share links.

Sources checked on 2026-12-12 include the
[s3manager README](https://github.com/cloudlena/s3manager#readme),
[Filestash README](https://github.com/mickael-kerjean/filestash#readme),
[MinIO console discussion](https://github.com/minio/minio/discussions/21316),
[mc command list](https://github.com/minio/mc#readme) and
[AWS CLI sync reference](https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html).
