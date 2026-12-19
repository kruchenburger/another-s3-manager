---
title: "Storage endpoint policy"
description: "Limit which private storage endpoints ASM can reach, review existing roles and troubleshoot ENDPOINT_NOT_ALLOWED."
---

# Storage endpoint policy

A web admin can choose where a role sends signed S3 requests. As the
operator, set `ASM_ALLOWED_STORAGE_ORIGINS` to restrict access to private
services and loopback addresses.

The policy covers every role with an explicit `endpoint_url`, in the database or
in a [managed file](configuration.md#managed-file). It applies to S3 requests from the web
UI, MCP and move jobs. The following roles are exempt.

- Roles defined through [s3manager environment variables](migrating-from-s3manager.md).
  ASM identifies them by their names in the environment.
- Roles without `endpoint_url`, including those using the AWS default
  endpoint or the operator's `AWS_ENDPOINT_URL`.

## Choose a mode

| `ASM_ALLOWED_STORAGE_ORIGINS` | Mode                                                                                                     | Public direct connections | Private and loopback connections | Proxied requests    |
| ----------------------------- | -------------------------------------------------------------------------------------------------------- | ------------------------- | -------------------------------- | ------------------- |
| Unset, new installation       | Strict                                                                                                   | Allowed                   | Refused                          | Refused             |
| Unset, upgraded from 1.x      | Compatible, see [Upgraded installations](#upgraded-installations)                                        | Allowed                   | Allowed                          | Allowed             |
| `none`                        | Strict                                                                                                   | Allowed                   | Refused                          | Refused             |
| Comma-separated origins       | Strict                                                                                                   | Allowed                   | Listed origins only              | Listed origins only |

An empty value counts as unset. `asm config status` shows the mode in use and where
it comes from.

In both modes, ASM refuses link-local, unspecified and multicast addresses
and known cloud metadata destinations wherever it can identify them.
Listing an origin cannot override that rule. The checks include `metadata`,
`metadata.google.internal`, IPv4 and IPv6 link-local addresses, AWS metadata
and pod identity addresses, and known Alibaba Cloud, Google Cloud and OCI
metadata IPs. For IPv6 addresses with an embedded IPv4 address, the stricter
classification applies.

Internal addresses include private networks, loopback, carrier-grade NAT
and IPv6 unique-local addresses. To allow only a local MinIO service and a
trusted internal store among these destinations, add the following setting
to the app's Compose environment and recreate the app.

```yaml
environment:
  ASM_ALLOWED_STORAGE_ORIGINS: "http://minio:9000,https://objects.example.org"
```

Use `http://host[:port]` or `https://host[:port]`. Omit credentials, paths
(including a trailing slash), queries, fragments and wildcards. Invalid
entries and forbidden IP literals stop startup. Use `none` alone to allow
no exceptions.

ASM matches the scheme, normalized host and effective port (80 for HTTP,
443 for HTTPS). A role endpoint can include a path. For example, list
`https://objects.example.org` for `https://objects.example.org/storage/v1/s3`.
For virtual-hosted buckets, a request to `bucket.objects.example.org` can
inherit that role's listing only with the same scheme and port. A separate
role with that bucket hostname needs its own entry for private access.

## Upgraded installations

An installation that already had accounts when it first started 2.0 keeps the
compatible mode, so that `http://minio:9000` or a storage behind `HTTPS_PROXY`
doesn't stop working. The log and the Settings page warn about it:
`Private storage access was preserved during upgrade. Ask the operator to review allowed storage origins.`

This is more than your old roles. **Any web admin can point any role at a private
address**, also a role created later. Link-local and cloud metadata addresses stay
refused.

To end it, choose one:

- **Set `ASM_ALLOWED_STORAGE_ORIGINS`** to the origins you use, or to `none`. The
  startup log lists the origins of your roles. Check each one before you copy it: a
  web admin may have supplied it. Only this variable is permanent, and it is the
  only way in [managed mode](configuration.md#managed-file).
- **In database mode, without a variable**, apply the current settings with the strict
  default. Use the number that `export` prints as `Source generation`:

```bash
docker compose exec app asm config export --output /tmp/settings.json &&
docker compose exec app asm config apply --from /tmp/settings.json \
  --if-generation 12 --endpoint-default strict
docker compose exec app rm -f /tmp/settings.json
```

Without the variable, compatible mode returns when you switch the installation to
managed mode, or go back to 1.8 and upgrade again. Moving from managed mode to the
database, and [recovering from a lost key](configuration.md#if-the-key-is-lost),
make it strict.

## When ASM checks a role

- **On save**, ASM checks new or changed endpoints without a DNS lookup.
  A policy refusal returns HTTP 422. Saving an unrelated setting leaves
  existing endpoints alone. A managed file can load even if a role
  will fail when used. A hostname such as `minio` passes here and is refused
  when it is used.
- **Before each request attempt**, ASM checks the outgoing host and proxy
  decision. On each new direct connection it checks the actual peer IP
  after TCP connects and before TLS or request bytes. This prevents DNS
  rebinding on ASM's direct connections, including retries.
- **When issuing a presigned link**, ASM checks the host in the returned
  URL, including any bucket prefix. It checks an IP literal directly or
  checks every DNS answer for a hostname. A failed lookup can prevent
  issuing a link.

If a request fails with HTTP 403 `ENDPOINT_NOT_ALLOWED` or the equivalent
MCP error, check the role's endpoint and the refusal in the ASM log. Verify the
destination independently before adding an origin. If a proxy is involved,
check its routing rules too. Changing the bucket list cannot fix a blocked
endpoint.

## What the policy cannot check

- **Proxies.** A proxy resolves the destination itself. ASM cannot see DNS
  rebinding through a proxy in either mode. Compatible mode still checks
  known hostnames and IP literals, but cannot check the final peer. Strict
  mode requires an explicit listing even for proxied public endpoints.
  List one only if you trust the proxy to filter outbound traffic. Otherwise
  set `NO_PROXY` for the storage endpoint host. The SDK chooses the proxy
  when it creates the client, before it constructs bucket hostnames.
- **Internal services in compatible mode.** A web admin can send requests
  signed with the role's keys to private and loopback hosts. ASM can return
  well-formed S3 error messages from those hosts.
- **Presigned links after issue.** The recipient's browser resolves the
  hostname again when opening the link. ASM cannot control that connection.

Use network egress rules to restrict where ASM and its proxy can connect
if you need stronger isolation.
