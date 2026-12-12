---
title: "Another S3 Manager vs mc and the AWS CLI"
description: "Choose a browser for interactive access or command-line tools for repeatable transfers, sync previews and MinIO administration."
---

# ASM vs mc and the AWS CLI

| Task                                   | Use                                                                                         |
| -------------------------------------- | ------------------------------------------------------------------------------------------- |
| Repeatable sync of a prefix            | [aws s3 sync](https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html); preview with `--dryrun` |
| Mirror between S3 servers              | [mc mirror](https://github.com/minio/mc#readme)                                             |
| MinIO server administration            | `mc admin`                                                                                  |
| Previews, drag-and-drop, download links | ASM, no local CLI needed                                                                   |
| Different buckets for different people | ASM [roles](../users-roles-permissions.md)                                                  |
| A move inside one bucket               | ASM [move](../folders-and-move.md), up to 50,000 objects by default                         |

- A sync leaves the originals in place. Remove the source separately if you
  want a move.
- [minio/mc](https://github.com/minio/mc) is archived since 2026-07-14. Check
  that it still matches your server.

Sources checked on 2026-12-12: the linked references and the
[AWS CLI repository](https://github.com/aws/aws-cli#readme). [All tools compared](index.md).
