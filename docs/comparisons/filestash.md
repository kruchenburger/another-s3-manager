---
title: "Another S3 Manager vs Filestash"
description: "Choose between one interface for several storage protocols and an S3 browser with bucket roles and MCP tokens."
---

# ASM vs Filestash

|                   | ASM                                                           | Filestash                                                     |
| ----------------- | ------------------------------------------------------------- | ------------------------------------------------------------- |
| Storage           | S3 and S3-compatible only                                     | S3, SFTP, SMB, WebDAV, FTP, NFS and more                      |
| Sign-in           | Local accounts or [OIDC](../sso.md)                           | Plugins: LDAP, htpasswd, passthrough, WordPress               |
| Access rules      | [Roles with bucket lists](../users-roles-permissions.md)      | Authorization plugins and rules                               |
| Block deletion    | Per instance or per role                                      | Through authorization rules                                   |
| AI agents         | [MCP server](../mcp.md), tokens tied to user accounts         | MCP gateway                                                   |
| License           | MIT                                                           | AGPL-3.0                                                      |

Choose **Filestash** when one team works with several protocols. Check which
plugins your installation has enabled.

Choose **ASM** when the storage is S3 and access is granted by bucket.

Sources checked on 2026-12-12: [Filestash README](https://github.com/mickael-kerjean/filestash#readme),
[plugin catalog](https://www.filestash.app/docs/plugin/) and
[plugin sources](https://github.com/mickael-kerjean/filestash/tree/master/server/plugin).
[All tools compared](index.md).
