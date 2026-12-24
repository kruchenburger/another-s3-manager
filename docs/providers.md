---
title: "Connect AWS S3 or MinIO to Another S3 Manager"
description: "Choose one of five role types, configure the endpoint and bucket list, and start with a read-only AWS policy."
---

# Connect a storage provider

Open **Admin Console → Roles**. A role is one set of storage credentials
plus the buckets it exposes.

## Choose a role type

| Choice in the form          | Config type     | What ASM uses                                                      |
| --------------------------- | --------------- | ------------------------------------------------------------------ |
| AWS credential chain        | `default`       | Credentials available to the AWS SDK in the running container      |
| Named AWS profile           | `profile`       | `profile_name` from AWS files accessible to the container          |
| STS assume role             | `assume_role`   | `role_arn` and base credentials permitted to call `sts:AssumeRole` |
| Static access key + secret  | `credentials`   | `access_key_id` and `secret_access_key`                            |
| Other S3-compatible service | `s3_compatible` | Both keys and a required `endpoint_url`                            |

Only **Other S3-compatible service** shows the endpoint, SSL and addressing
fields. The other types accept `endpoint_url` too, in a file that you
[apply or manage](configuration.md) or through `POST /api/config`, under the same
[endpoint policy](endpoint-policy.md).

On a new installation the operator must first
[allow endpoints on private addresses](endpoint-policy.md#choose-a-mode), such as
`http://minio:9000`.

## Connect MinIO

Use the S3 API port, not the console port. Recipients of temporary links must
reach the same host: a container-only hostname works for browsing but breaks
shared links.

The same role in the `roles` array of a [settings file](configuration.md):

```json
{
  "name": "MinIO photos",
  "type": "s3_compatible",
  "endpoint_url": "https://objects.example.org",
  "access_key_id": "REPLACE_WITH_ACCESS_KEY_ID",
  "secret_access_key": "REPLACE_WITH_SECRET_ACCESS_KEY",
  "use_ssl": true,
  "verify_ssl": true,
  "addressing_style": "path",
  "allowed_buckets": ["photos"]
}
```

- `addressing_style`: `path` (`host/bucket`), `virtual` (`bucket.host`) or
  `auto`. `path_style: true` means `path` when `addressing_style` is unset.
- `allowed_buckets`: omitted means every bucket the credentials can access.
  [All choices](users-roles-permissions.md#give-someone-one-bucket).
- Keep `use_ssl` and `verify_ssl` on for an HTTPS endpoint.
- `endpoint_url` may carry a path when the provider needs one (Supabase Storage
  serves S3 at `https://<project>.supabase.co/storage/v1/s3`). ASM never shows
  what the endpoint returned when it isn't an S3 answer: such a failure reads
  "The storage endpoint returned a response ASM could not read" and the details
  stay in the server log.
- Protect a file with credentials. A managed file can name
  [environment variables](configuration.md#managed-file) instead.

## AWS IAM policy for browsing and downloading

List and read access to one bucket. Set `allowed_buckets` to
`["example-photos"]`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-photos"
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::example-photos/*"
    }
  ]
}
```

| To do this                    | Also allow                                                        |
| ----------------------------- | ----------------------------------------------------------------- |
| List buckets without a bucket list | `s3:ListAllMyBuckets` on `*`                                 |
| Upload or copy                | `s3:PutObject` on the destination                                 |
| Move                          | `s3:DeleteObject` on the source                                   |
| MCP move on a versioned bucket | `s3:GetObjectVersion` (optional: pins the exact source version)  |

See the [AWS action reference](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)
for encryption keys and other cases.

## What is tested

CI covers MinIO (`s3_compatible`) and the four AWS types on the ministack
emulator. Cloudflare R2, Wasabi and DigitalOcean Spaces are on a manual
checklist only.

[Testing storage backends](testing-backends.md) · [Grant a role](users-roles-permissions.md)
