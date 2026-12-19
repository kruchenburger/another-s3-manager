---
title: "Another S3 Manager FAQ"
description: "Troubleshoot missing buckets, failed sign-ins and broken download links. Learn how to back up ASM and run it on Kubernetes."
---

# Frequently asked questions

## Why can I sign in but see no buckets?

- The user's role no longer exists, or
- the bucket names or storage permissions are wrong, or
- the role has no bucket list and the credentials lack `s3:ListAllMyBuckets`.

See [provider setup](providers.md).

## Why does ASM report ENDPOINT_NOT_ALLOWED?

The [storage endpoint policy](endpoint-policy.md) blocked the destination.
Check the role's endpoint and any proxy. In strict mode the operator must
explicitly allow private and proxied origins. New installations are strict.

## Why does editing config.json change nothing?

Since 2.0 the settings are in the database, unless the file was mounted read-only. See
[Configuration](configuration.md).

## Why does login fail on local HTTP?

Set `COOKIE_SECURE=false` and recreate the container. Keep it `true` on HTTPS.
See also [the admin password](quick-start.md#the-admin-password).

## Why does a shared link fail when the file opens in ASM?

A link goes straight to storage, not through ASM. The recipient must reach the
storage endpoint. A temporary AWS session can also expire before the link does.

## Can I restrict access to a folder or prevent overwrites?

No. Access is by role and bucket, and blocking deletion still allows
overwrites. Use [read-only storage credentials](providers.md#aws-iam-policy-for-browsing-and-downloading).

## Can a read-only agent share files?

Yes, through signed links. See the [MCP threat model](mcp.md#threat-model).

## Can I run multiple replicas on Kubernetes?

No. ASM keeps [move jobs](folders-and-move.md) in memory even with
[PostgreSQL or MySQL](database.md). Run one instance and keep `DATA_DIR`
on a volume. No Helm chart is published. Settings can stay in a ConfigMap:
[Configuration on Kubernetes](configuration.md#kubernetes).

## How do I back up ASM?

Save the data directory with its configuration key and, with PostgreSQL or MySQL, a
dump of that database: [Backups](database.md#backups). Objects are backed up through
your provider.

## Where can I check service health?

[Health check](observability.md#health-check) and [Prometheus metrics](observability.md).
