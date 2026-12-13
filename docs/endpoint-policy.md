---
title: "Storage endpoint policy"
description: "Limit which private storage endpoints ASM can reach, review existing roles and troubleshoot ENDPOINT_NOT_ALLOWED."
---

# Storage endpoint policy

A web admin can choose where a role sends signed S3 requests. As the
operator, set `ASM_ALLOWED_STORAGE_ORIGINS` to restrict access to private
services and loopback addresses.

The policy covers every `config.json` role with an explicit `endpoint_url`,
including roles in a read-only file. It applies to S3 requests from the web
UI, MCP and move jobs. The following roles are exempt.

- Roles defined through [s3manager environment variables](migrating-from-s3manager.md).
  ASM identifies them by their names in the environment.
- Roles without `endpoint_url`, including those using the AWS default
  endpoint or the operator's `AWS_ENDPOINT_URL`.

## Upgrade to 1.5.0

Private MinIO installations, Compose service names such as `http://minio:9000`,
`http://localhost:9000` and installations behind `HTTPS_PROXY` keep working
in the default compatible mode. File roles pointing at `169.254.x.x` or a
cloud metadata host stop working. If you intentionally run storage at such
an address, define the role through environment variables.

In compatible mode, startup lists the endpoint origins of applicable roles
in a warning. **Review each origin before trusting it.** A web admin may
have supplied it. Do not copy the inventory wholesale into the allow-list.
In 2.0.0 an unset variable will mean no private destinations.

## Choose a mode

| `ASM_ALLOWED_STORAGE_ORIGINS` | Mode                       | Public direct connections | Private and loopback connections | Proxied requests    |
| ----------------------------- | -------------------------- | ------------------------- | -------------------------------- | ------------------- |
| Unset or empty                | Compatible (1.5.0 default) | Allowed                   | Allowed                          | Allowed             |
| `none`                        | Strict                     | Allowed                   | Refused                          | Refused             |
| Comma-separated origins       | Strict                     | Allowed                   | Listed origins only              | Listed origins only |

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

## When ASM checks a role

- **On save**, ASM checks new or changed endpoints without a DNS lookup.
  A policy refusal returns HTTP 422. Saving an unrelated setting leaves
  existing endpoints alone. A hand-edited file can load even if a role
  will fail when used.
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
