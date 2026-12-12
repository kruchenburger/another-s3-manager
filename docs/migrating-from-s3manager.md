---
title: "Switch from cloudlena/s3manager to Another S3 Manager"
description: "Recreate connections, map endpoint and TLS settings, then verify user access before retiring s3manager."
---

# Migrate from cloudlena/s3manager

Keep your objects in their existing buckets. The migration changes the UI
and the accounts people use to sign in.

<!-- prettier-ignore -->
!!! note "Manual setup required"
    ASM cannot import s3manager's `S3_1_…` environment variables.
    Environment compatibility (ASM-62) has not been implemented.

## Map one connection at a time

For a custom endpoint with keys, choose **Admin Console → Roles → Other
S3-compatible service** (`s3_compatible`). The `credentials` form has
no endpoint field.

| [s3manager settings](https://github.com/cloudlena/s3manager#readme) | ASM role                                                                                                          |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `S3_1_NAME`                                                         | A distinct role name                                                                                              |
| `S3_1_ENDPOINT` and `S3_1_USE_SSL`                                  | Include the scheme in `endpoint_url`, for example `https://objects.example.org`. Match **Use SSL** to the scheme. |
| `S3_1_SKIP_SSL_VERIFICATION`                                        | The sense is reversed. Keep **Verify SSL** on when skip is false.                                                 |
| `S3_1_ACCESS_KEY_ID`, `S3_1_SECRET_ACCESS_KEY`                      | Supply the corresponding key pair or issue a new pair for ASM.                                                    |
| `S3_1_REGION`                                                       | Set the provider's region.                                                                                        |

Check [addressing style](providers.md#connect-minio) and set
`allowed_buckets` for each role. For standard AWS connections, choose
the matching [AWS credential source](providers.md#choose-a-role-type).

## Verify before switching traffic

1. [Run ASM](quick-start.md) on a separate port. Keep s3manager available.
2. Create local users or set up [SSO](sso.md). Grant roles explicitly.
3. Sign in as a non-admin user. Verify the intended buckets appear and
   unrelated buckets stay hidden. Open a known object.
4. Test a short-lived link from the recipient's network. If writes are
   needed, test them on a disposable object in a test bucket.
5. Keep a separate tool for bucket creation, deletion and policy editing.
   Retire the old UI after users have switched and review shared credentials.

[Compare the two interfaces](comparisons/s3manager.md)
