---
title: "Move and rename folders in S3: how Another S3 Manager does it"
description: "S3 has no rename or move. Another S3 Manager copies then deletes with a preflight, progress tracking and safe cleanup. Limits, behaviour and when to use the AWS CLI instead."
---

# Folders and move

S3 has no folders, rename or move: a "folder" is a key prefix, and a move is a copy
followed by a delete. ASM hides that behind a normal file-manager experience and keeps
you informed while it happens.

## What you can do

- **New folder**: creates an empty folder marker. It refuses a name that collides with
  an existing file.
- **Move to…** with an optional new name, multi-select, and drag and drop (including
  onto breadcrumbs). There is no separate Rename action: renaming is a move.
- Progress for every move in one tray.

## How a move runs

1. **Preflight** counts objects and bytes of an immutable plan and shows it before any
   write.
2. **Copy** runs with 8 parallel workers per job.
3. **Delete** of the source starts only after the copy completes.

Until deletion starts, the source is still complete. After it starts, a complete copy
exists at the destination. If a job fails you get a paginated list of failures.
**Cleanup** removes partial copies of that job, only before source deletion has begun,
and skips destination objects whose ETag changed since.

A move needs delete permission: it is blocked by `DISABLE_DELETION` and by a role with
`allow_delete: false`. See [permissions](users-roles-permissions.md#switching-off-deletion).

## Limits

| Limit | Value |
| --- | --- |
| Objects per move | 50,000 by default (`MOVE_MAX_OBJECTS` or config `move_max_objects`). Enumeration stops as soon as the limit is exceeded. |
| Items per request | 1,000, and 256 KiB of JSON |
| Running jobs | 2 per user, 4 in total |
| Preflights | 10 per user per minute |
| Job history | finished jobs are kept for one hour, at most 200 |

For a very large folder, use the [AWS CLI](comparisons/cli.md) instead.

## Caveats worth knowing

- Jobs live in memory in one process. A restart loses the registry and nothing
  resumes on its own.
- ASM coordinates its own web and MCP writes. External clients and other replicas are
  not coordinated.
- Multipart copies above 5 GiB keep content metadata but not tags.
- On versioned buckets the delete adds a marker: older versions stay.
- Moves run inside one role; cross-role or cross-provider copy is not supported.
