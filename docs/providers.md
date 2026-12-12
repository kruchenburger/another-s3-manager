---
title: "Providers: AWS S3, MinIO and S3-compatible storage in Another S3 Manager"
description: "Which storage Another S3 Manager works with, how a role holds the connection (default, profile, assume role, keys, endpoint) and what is actually tested."
---

# Providers

ASM talks to storage through the S3 API with boto3, so anything that speaks S3 can be
a target. A **role** is one connection config; you can add as many as you like and
switch between them in the UI.

## Role types

| Type | What it does |
| --- | --- |
| `default` | Uses the standard AWS credential chain (env, instance or task role). |
| `profile` | Uses a named profile from a mounted `~/.aws`. |
| `assume_role` | Calls STS `AssumeRole` for `role_arn` and refreshes the temporary credentials automatically. |
| `credentials` | Uses an access key id and secret stored in the role. |

Any role can also set `endpoint_url`, `use_ssl`, `verify_ssl`, `path_style` (or
`addressing_style`) for S3-compatible services, plus `allowed_buckets` to limit which
buckets the role can reach.

```json
{
  "roles": [
    { "name": "AWS Production", "type": "assume_role",
      "role_arn": "arn:aws:iam::123456789012:role/S3Access" },
    { "name": "Local MinIO", "type": "credentials",
      "access_key_id": "minioadmin", "secret_access_key": "minioadmin",
      "endpoint_url": "http://minio:9000", "path_style": true }
  ]
}
```

Roles are normally edited in **Admin console → Roles**. The secret key is kept when you
save an edit with the field left blank.

## What is tested

| Target | How it is covered |
| --- | --- |
| **MinIO** (`s3_compatible`) | End-to-end browser tests in CI against a real MinIO. |
| **AWS S3 paths** (`assume_role`, `credentials`, `profile`, default chain) | CI runs them against the ministack AWS emulator. A real-AWS smoke checklist covers what an emulator cannot (IAM deny). |

Cloudflare R2, Wasabi and DigitalOcean Spaces use the same S3 code path through
`endpoint_url`, but they are **not in CI**; they are only on a manual real-endpoint
checklist. ASM does not claim more than that. Details: [Testing storage backends](testing-backends.md).

## IAM permissions

The minimum for full use of one bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET" },
    { "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET/*" }
  ]
}
```

- `s3:ListBucket`: browsing.
- `s3:GetObject`: download, preview, share links, and the source of a copy or move.
- `s3:PutObject`: upload and the destination of a copy or move.
- `s3:DeleteObject`: delete and the source-removal half of a move.
- `s3:GetObjectVersion` (optional): lets moves on versioned buckets copy the exact version.
- `s3:ListAllMyBuckets` on `*`: only if you do not list `allowed_buckets` per role.

For a read-only setup, `s3:ListBucket` plus `s3:GetObject` is enough. Enforce
read-only at the storage policy too: ASM's own switches are a second layer, not a
replacement.
