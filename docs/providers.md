---
title: "Connect AWS S3 or MinIO to Another S3 Manager"
description: "Choose one of five role types, configure the endpoint and bucket list, and start with a read-only AWS policy."
---

# Connect a storage provider

Open **Admin Console → Roles**. Each role connects ASM to storage using
one set of credentials. Choose the connection type first, then set the
buckets this role should expose.

## Choose a role type

| Choice in the form          | Config type     | What ASM uses                                                      |
| --------------------------- | --------------- | ------------------------------------------------------------------ |
| AWS credential chain        | `default`       | Credentials available to the AWS SDK in the running container      |
| Named AWS profile           | `profile`       | `profile_name` from AWS files accessible to the container          |
| STS assume role             | `assume_role`   | `role_arn` and base credentials permitted to call `sts:AssumeRole` |
| Static access key + secret  | `credentials`   | `access_key_id` and `secret_access_key`                            |
| Other S3-compatible service | `s3_compatible` | Both keys and a required `endpoint_url`                            |

Only **Other S3-compatible service** shows the endpoint, SSL and addressing
controls. The backend also accepts `endpoint_url` on the other role types
in `config.json`. To enter the endpoint through the UI, use `s3_compatible`.

## Connect MinIO

Enter the S3 API URL reachable from ASM. Use the API port, rather than the
console port. For presigned links, the recipient must also be able to reach
the signed host. A container-only hostname can work for browsing while
downloads through shared links fail.

Example role inside the `roles` array of `config.json`. Replace the sample
host, bucket and both key placeholders before use.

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

- **Use SSL** (`use_ssl`) and **Verify SSL** (`verify_ssl`) should stay
  enabled with an HTTPS endpoint and a trusted certificate.
- **Addressing style** selects `host/bucket` (`path`), `bucket.host`
  (`virtual`) or SDK selection (`auto`). In a file, `path_style: true`
  selects path addressing when `addressing_style` is unset.
- Set `allowed_buckets` explicitly. An empty or omitted list allows every
  bucket the credentials can access. Protect the config file and its backups
  as secrets.

## AWS IAM policy for browsing and downloading

Set `allowed_buckets` to `["example-photos"]` and replace the bucket name
in both resource ARNs. This example grants list and read access to current
objects. Check the effect of any other policies on the same identity.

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

Without a bucket list, ASM calls `ListBuckets`, which requires
`s3:ListAllMyBuckets` on `*`. Uploads and copies need `s3:PutObject` on
the destination. Moves also need `s3:DeleteObject` on the source. MCP moves
on versioned buckets use the optional `s3:GetObjectVersion` to copy the exact
source version, and fall back to an unpinned copy without it. Check the
[AWS action reference](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)
for additional requirements such as encryption keys.

## What is tested

CI exercises MinIO with `s3_compatible` and the four AWS paths with the
ministack emulator. Cloudflare R2, Wasabi and DigitalOcean Spaces appear
only on a manual real-endpoint checklist. Verify your endpoint before rollout.

[Testing storage backends](testing-backends.md) · [Grant a role](users-roles-permissions.md)
