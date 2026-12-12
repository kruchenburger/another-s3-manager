---
title: "Another S3 Manager vs mc and the AWS CLI"
description: "Choose a browser for interactive access or command-line tools for repeatable transfers, sync previews and MinIO administration."
---

# ASM vs mc and the AWS CLI

## For repeatable transfers

Use [mc mirror](https://github.com/minio/mc#readme) to synchronize objects
or [AWS CLI s3 sync](https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html)
to transfer a directory or prefix. With the AWS CLI, use `--dryrun` to
check the destination and selected files before transferring data.

A sync can leave the originals in place. Plan source removal separately
if the goal is a move. For MinIO server administration, `mc` also provides
the `admin` command.

GitHub marks [minio/mc](https://github.com/minio/mc) as archived since
2026-07-14, so check that the client still matches your server version.

## For interactive work

Choose ASM when colleagues need previews, drag-and-drop uploads or
temporary download links without setting up a local CLI. Grant each user
the [roles](../users-roles-permissions.md) they need. The web interface
tracks [same-bucket moves](../folders-and-move.md) of up to 50,000 objects
by default.

Sources checked on 2026-12-12 include the linked command references and
the [AWS CLI repository](https://github.com/aws/aws-cli#readme).
