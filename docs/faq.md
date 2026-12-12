---
title: "Another S3 Manager FAQ"
description: "Troubleshoot missing buckets, failed sign-ins and broken download links. Learn how to back up ASM and run it on Kubernetes."
---

# Frequently asked questions

## Why can I sign in but see no buckets?

Check whether the user has a role that still exists. For a restricted
role, check the bucket names and storage permissions. Without an explicit
bucket list, AWS bucket discovery needs `s3:ListAllMyBuckets`.
See [provider setup](providers.md).

## Why does login fail on local HTTP?

For a local HTTP test, set `COOKIE_SECURE=false` and recreate the container.
For HTTPS, leave secure cookies enabled. See the [Docker examples](quick-start.md)
or [recover the admin password](quick-start.md#the-admin-password).

## Why does a shared link fail when the file opens in ASM?

Check whether the recipient can reach the storage endpoint. A browser
download through ASM and a signed GET directly from storage use different
network paths. A temporary AWS session can expire before the requested
link lifetime ends.

## Can I restrict access to a folder or prevent overwrites?

ASM grants access by role and bucket. It has no prefix restriction.
Blocking deletion still allows uploads to existing keys when storage permits.
Use [read-only storage permissions](providers.md#aws-iam-policy-for-browsing-and-downloading)
where files must remain unchanged.

## Can a read-only agent share files?

Yes. Review [signed links and other MCP risks](mcp.md#threat-model)
before approving tool calls.

## Can I run multiple replicas on Kubernetes?

Plan for a single instance. ASM uses SQLite and keeps [move jobs](folders-and-move.md)
in process memory. Persist `DATA_DIR` on a volume and protect any separately
mounted configuration containing credentials. No Helm chart is published.

## How do I back up ASM?

Wait for moves to finish. Stop ASM and back up `DATA_DIR` together with
any separately configured `S3_FILE_MANAGER_CONFIG` file. For a live database,
use SQLite's online backup facility, such as `sqlite3 .backup`. Copying
only the running database file can miss changes in the WAL.

Protect backups like credentials. Back up the objects separately through
your storage provider.

## Where can I check service health?

See [health checks](observability.md#health-check), [Prometheus metrics](observability.md)
and the [accessibility checks](accessibility.md) for the web interface.
