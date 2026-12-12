---
title: "Move and rename S3 files and folders in ASM"
description: "Preview a move, understand the copy and delete phases, and recover when a job leaves files in both locations."
---

# Move and rename files and folders

ASM treats a folder as a key prefix. **New folder** creates an empty marker.
To rename a file or folder, select **Move to…**, choose its current parent
and enter a new name. To relocate several items, select them together and
choose a destination in the same bucket and role.

A move needs [delete permission](users-roles-permissions.md#switching-off-deletion)
even when you only want to change a name.

## What happens during a move

1. **Preflight** counts the objects and bytes without writing. ASM builds
   the plan again when the job starts. Keep other writers away from both
   locations during the move.
2. **Copy** runs with up to eight workers per job. Source deletion starts
   only after the copy phase succeeds.
3. **Verify** checks the source again. ASM reports new keys and changes
   in size or ETag. Unchanged objects can still proceed to deletion.
4. **Delete** removes eligible source objects in batches. Watch the move
   tray for progress and failures.

## If files appear in both places

- **Before source deletion starts**, ASM has left the originals in place.
  Review the failures. Cleanup can remove copies recorded by this job and
  skips destination objects whose ETags have changed.
- **Once deletion starts**, cleanup is unavailable. Compare the remaining
  source keys with the destination and resolve reported failures individually.
  A partial failure can leave some files in both places.
- **After a restart**, jobs and cleanup records are gone. Inspect both
  locations before starting another move. Jobs do not resume automatically.

ASM coordinates its own writes within one process. Other clients can change
objects between verification and deletion. On versioned buckets, deletion
can leave older versions behind. Multipart copies above 5 GiB preserve
content metadata but omit object tags.

## Limits

| Resource                               | Limit                           |
| -------------------------------------- | ------------------------------- |
| Selected items per request             | 1,000 items and 256 KiB of JSON |
| Unique objects after expanding folders | 50,000 by default               |
| Preflight requests                     | 10 per user per minute          |
| Running jobs                           | 2 per user and 4 overall        |
| Finished jobs                          | Up to 200 for at most one hour  |

`move_max_objects` in configuration overrides `MOVE_MAX_OBJECTS` in the
environment. A single folder can exceed the object limit. Split it into
smaller moves or consider [command-line transfer tools](comparisons/cli.md).
