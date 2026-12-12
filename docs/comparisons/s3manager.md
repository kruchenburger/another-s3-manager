---
title: "Another S3 Manager vs cloudlena/s3manager"
description: "Compare Another S3 Manager and cloudlena/s3manager: login, multiple accounts, bucket administration and when the simpler tool is the right choice."
---

# Another S3 Manager vs cloudlena/s3manager

[cloudlena/s3manager](https://github.com/cloudlena/s3manager) is a small Go web UI for
S3. If you are the only user, it is simpler than ASM. Read on to see where that stops
being true.

*Source: the [s3manager README](https://github.com/cloudlena/s3manager#readme), read 2026-12-12.*

| | cloudlena/s3manager | Another S3 Manager |
| --- | --- | --- |
| Login | None documented: whoever reaches it can use every configured account | Users, roles, OIDC SSO |
| Configuration | Environment variables (`S3_1_…`, `S3_2_…`) | Admin console plus `config.json` |
| Several accounts side by side | Yes | Yes (roles) |
| Different people see different buckets | No | Yes: roles with `allowed_buckets` |
| Create or delete buckets, edit bucket policies | Yes | No |
| Object versions, public-access check | Shows versions and metadata; checks public access | No |
| Download several objects as a ZIP | Yes | No |
| Time-limited download links | Yes | Yes, up to 7 days |
| Move or rename folders | Not in its feature list | Yes, with preflight and progress |
| AI agents | Not in its feature list | MCP server with tokens |
| Runtime | Go binary | Python app, one container with SQLite |
| GitHub stars (2026-12-12) | ~1,080 | fewer; a newer project |

## Pick s3manager when

- you are the only user, or everyone with network access is trusted with every account;
- you need to create buckets or edit policies from a browser;
- you want the smallest possible tool.

## Pick ASM when

- different people should see different buckets and nobody should hold the keys;
- you want sign-in through your identity provider;
- you want deletion switched off for a role, or AI agents with limited tokens.

Moving over: [migrating from s3manager](../migrating-from-s3manager.md).
