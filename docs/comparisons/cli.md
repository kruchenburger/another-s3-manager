---
title: "Another S3 Manager vs mc and the AWS CLI"
description: "When to use a web UI like Another S3 Manager and when the MinIO client (mc) or the AWS CLI is the better tool for S3 work."
---

# Another S3 Manager vs `mc` and the AWS CLI

The command-line tools are the reference way to work with S3. ASM does not try to
replace them.

| | `mc` / AWS CLI | Another S3 Manager |
| --- | --- | --- |
| Bucket administration (create, policy, versioning, lifecycle) | Yes | No |
| Bulk transfer of huge trees | Best choice | Moves capped at 50,000 objects by default |
| Scripting and automation | Yes | MCP for agents; the REST API is cookie-authenticated, not for scripts |
| Giving a colleague access to one bucket | Needs keys or IAM work | Create a user, grant a role |
| Visual browsing, previews, drag and drop | No | Yes |

**Use both.** Admins keep the CLI for administration and migrations; ASM gives
everyone else a safe window into the data.
