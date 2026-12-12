---
title: "Migrating from cloudlena/s3manager to Another S3 Manager"
description: "How to move from cloudlena/s3manager to Another S3 Manager: what maps to what, what is manual today, and what ASM does not do that s3manager does."
---

# Migrating from cloudlena/s3manager

[cloudlena/s3manager](https://github.com/cloudlena/s3manager) is configured entirely
through environment variables and has no login. ASM keeps connections in the app and
puts users in front of them.

!!! info "No automatic import, no env compatibility"
    ASM cannot read s3manager's environment variables or config today. A compatibility
    mode was considered (ticket ASM-62) and **is not built**. Migration is manual, and
    for a handful of accounts it takes minutes.

## Map the concepts

| s3manager | ASM |
| --- | --- |
| An account defined by env vars (endpoint, keys, region, SSL) | A **role** of type `credentials` with `endpoint_url`, `use_ssl`, `verify_ssl`, `path_style` |
| Everyone who can reach the app sees every account | Users are granted roles; roles can list `allowed_buckets` |
| No login | Local users, or [OIDC single sign-on](sso.md) |
| Config changes need a restart | Roles are edited in the admin console |

## Steps

1. [Run ASM](quick-start.md) next to s3manager (different port) and change the admin password.
2. For each s3manager account, create a role in **Admin console → Roles** with the same
   endpoint and keys. Test it by opening a bucket.
3. Optionally set `allowed_buckets` on each role.
4. Create users and grant roles, or configure [SSO](sso.md).
5. Retire s3manager when everyone is on ASM. Your data stays in the buckets; nothing is migrated.

## What you lose

ASM does no bucket administration. If you used s3manager to create or delete buckets or
edit bucket policies, keep using it, or use `mc admin` or the AWS CLI for that. See
[ASM vs s3manager](comparisons/s3manager.md).
