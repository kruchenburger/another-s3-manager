---
title: "FAQ: Another S3 Manager"
description: "Answers about Another S3 Manager: providers, bucket administration, permissions, deletion, MCP, SSO, high availability, backups, Kubernetes and licensing."
---

# FAQ

### What storage does it work with?
AWS S3 and S3-compatible services through an endpoint URL. MinIO and the AWS paths are
tested in CI; others use the same code but are not in CI. See [Providers](providers.md).

### Can it create buckets or edit bucket policies?
No. It manages the data inside buckets. See [what it is not](index.md#what-it-is-not).

### Can I limit a user to one folder (prefix)?
No. Access is per bucket (`allowed_buckets` on a role). Prefix scoping does not exist.

### Can I stop people deleting files?
Yes: `DISABLE_DELETION=true` for the whole instance, or `"allow_delete": false` on a
role (applies to admins too). Overwriting an existing key is not blocked.
See [permissions](users-roles-permissions.md#switching-off-deletion).

### Does it have SSO?
Yes, OpenID Connect with role mapping from claims. See [SSO](sso.md).

### Is it safe to let an AI agent use it?
With limits. Tokens are read-only by default and carry the owner's roles and buckets.
Read the [threat model](mcp.md#threat-model) first.

### Can I run several replicas?
No. It is a single instance on SQLite, and move jobs live in one process's memory.

### How do I back up?
Back up the `DATA_DIR` volume (SQLite database and `config.json`). The database runs in
WAL mode, so copy it with `sqlite3 .backup` or stop the app first. A plain file copy of
a running instance can be inconsistent. Your objects stay in your buckets.

### Does it run on Kubernetes?
The container is ready for it (ConfigMap for `config.json`, a PVC for `DATA_DIR`).
No Helm chart is published yet.

### I lost the admin password.
Run `python -m another_s3_manager.reset_admin_password` in the container.
See [Quick start](quick-start.md#the-admin-password).

### Where are metrics?
`/metrics` in Prometheus format, optionally behind basic auth. See [observability](observability.md).

### Licence?
MIT.
