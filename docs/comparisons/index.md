---
title: "Which S3 tool fits your team?"
description: "A capability matrix for Another S3 Manager, cloudlena/s3manager, Filestash, MinIO Console and the command-line clients."
---

# Choose an S3 tool

Checked on 2026-12-12 against the sources below.

| Capability              | ASM    | s3manager  | Filestash | MinIO Console | mc / AWS CLI |
| ----------------------- | ------ | ---------- | --------- | ------------- | ------------ |
| Sign-in and users       | ✓      | ✗          | ✓         | ✓ [^minio]    | — [^cli]     |
| Buckets per user        | ✓      | ✗          | partial   | ✓ [^minio]    | — [^cli]     |
| SSO (OIDC)              | ✓      | ✗          | —         | —             | —            |
| Block deletion          | ✓      | ✓ [^del]   | partial   | ✓ [^minio]    | — [^cli]     |
| MCP for AI agents       | ✓      | ✗          | ✓         | ✗             | ✗            |
| Move and rename         | ✓      | ✗          | ✓         | —             | ✓            |
| Temporary links         | ✓      | ✓          | ✓ [^fs]   | —             | ✓            |
| Several S3 accounts     | ✓      | ✓          | ✓         | ✗             | ✓            |
| Create buckets, policies | ✗     | ✓          | —         | ✗ [^admin]    | ✓            |
| SFTP, SMB, WebDAV       | ✗      | ✗          | ✓         | ✗             | ✗            |
| Prometheus metrics      | ✓      | ✗          | —         | —             | ✗            |
| Docker image            | ✓      | ✓          | ✓         | ✓ [^bundled]  | —            |
| License                 | MIT    | Apache-2.0 | AGPL-3.0  | AGPL-3.0      | AGPL-3.0 / Apache-2.0 |
| Repository              | active | active     | active    | archived      | archived / active |

✓ yes · ✗ no · partial: needs a plugin or rules you write · — not applicable,
or not stated in the sources.

[^minio]: You sign in as a MinIO server user. Policies on the server decide access.
[^cli]: A CLI acts as the storage identity that runs it. The storage policy decides access.
[^del]: `ALLOW_DELETE=false` applies to the whole instance. ASM can also block deletion per role.
[^fs]: Filestash share links, served by Filestash.
[^admin]: Removed from the community build in `RELEASE.2025-05-24`. The [georgmangold/console](minio-console.md) fork keeps them.
[^bundled]: Bundled in the MinIO server image.

## Start from the task

| Task                                         | Start here                                                 |
| -------------------------------------------- | ---------------------------------------------------------- |
| Different buckets for different people       | [ASM roles and permissions](../users-roles-permissions.md) |
| Create buckets and edit policies in a browser | [cloudlena/s3manager](s3manager.md)                       |
| S3 and SFTP in one interface                 | [Filestash](filestash.md)                                  |
| Administer a MinIO server                    | [MinIO options](minio-console.md)                          |
| Repeat a large transfer on a schedule        | [mc and AWS CLI](cli.md)                                   |
| Give an AI agent read access                 | [ASM MCP tokens](../mcp.md)                                |

Sources: [s3manager README](https://github.com/cloudlena/s3manager#readme) and
[routes](https://github.com/cloudlena/s3manager/blob/main/main.go),
[Filestash README](https://github.com/mickael-kerjean/filestash#readme) and
[plugins](https://github.com/mickael-kerjean/filestash/tree/master/server/plugin),
[MinIO discussion #21316](https://github.com/minio/minio/discussions/21316),
[minio/minio](https://github.com/minio/minio), [minio/mc](https://github.com/minio/mc#readme),
[AWS CLI](https://github.com/aws/aws-cli#readme).
