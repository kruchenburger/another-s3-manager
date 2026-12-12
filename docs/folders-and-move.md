---
title: "Move and rename S3 files and folders in ASM"
description: "Preview a move, understand the copy and delete phases, and recover when a job leaves files in both locations."
---

# Move and rename files and folders

- A folder is a key prefix. **New folder** creates an empty marker.
- **Move to…** moves the selection within the same bucket and role. To rename,
  keep the parent and enter a new name.
- A move is copy + delete, so it needs
  [delete permission](users-roles-permissions.md#switching-off-deletion).

## Phases

| Phase     | What happens                                                                              |
| --------- | ----------------------------------------------------------------------------------------- |
| Preflight | Counts objects and bytes, writes nothing. The plan is rebuilt when the job starts.        |
| Copy      | Up to 8 workers per job. Deletion starts only after the copy succeeds.                    |
| Verify    | Rechecks the source and reports new keys and changed sizes or ETags.                      |
| Delete    | Removes unchanged source objects in batches. Progress and failures are in the move tray.  |

Keep other writers away from both locations during a move.

## If files are in both places

| When                    | What to do                                                                                     |
| ----------------------- | ---------------------------------------------------------------------------------------------- |
| Before deletion started | The originals are intact. Cleanup removes this job's copies and skips ones whose ETag changed. |
| After deletion started  | No cleanup. Compare source and destination and resolve the reported failures.                  |
| After a restart         | Jobs and cleanup records are gone and nothing resumes. Inspect both locations first.           |

- ASM coordinates only its own writes, within one process. Other clients can
  change objects between verification and deletion.
- On versioned buckets, deletion leaves older versions.
- Multipart copies above 5 GiB keep content metadata but drop object tags.

## Limits

| Resource                               | Limit                           |
| -------------------------------------- | ------------------------------- |
| Selected items per request             | 1,000 items and 256 KiB of JSON |
| Unique objects after expanding folders | 50,000 by default               |
| Preflight requests                     | 10 per user per minute          |
| Running jobs                           | 2 per user and 4 overall        |
| Finished jobs                          | Up to 200 for at most one hour  |

`move_max_objects` in the config overrides `MOVE_MAX_OBJECTS`. For a larger
folder, split the move or use a [CLI](comparisons/cli.md).
