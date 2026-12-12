import { ActionIcon, Menu, Tooltip } from "@mantine/core";
import {
  Download,
  Eye,
  MoreVertical,
  Share2,
  Trash2,
  FolderInput,
} from "lucide-react";

import { MOVE_DISABLED, DELETION_DISABLED } from "@/features/files/utils/folderOperations";

interface FileRowActionsMenuProps {
  isDirectory: boolean;
  canPreview: boolean;
  filename: string;
  onDownload: () => void;
  onCopyUrl: () => void;
  onPreview: () => void;
  onDelete: () => void;
  onMove?: () => void;
  /** When true, Delete is rendered disabled (deletion off in server config). */
  disabled?: boolean;
  deletionReason?: string;
  /** When set, Copy URL renders disabled with this reason (SSE-C roles). */
  presignUnavailableReason?: string | null;
}

/** Compact touch variant of FileActions: a single ⋮ trigger + menu.
 * Rendered below the sm breakpoint only (see FileRow) — four inline icons
 * would starve the Name column on phones. Desktop keeps the inline
 * hover-reveal icons; the per-link TTL override (a right-click affordance)
 * is desktop-only, so the menu's Copy URL always uses the default TTL. */
export function FileRowActionsMenu({
  isDirectory,
  canPreview,
  filename,
  onDownload,
  onCopyUrl,
  onPreview,
  onDelete,
  onMove,
  disabled = false,
  deletionReason,
  presignUnavailableReason,
}: FileRowActionsMenuProps) {
  return (
    <Menu position="bottom-end" withinPortal>
      <Menu.Target>
        <ActionIcon
          variant="subtle"
          color="gray"
          aria-label={`Actions for ${filename}`}
        >
          <MoreVertical size={16} />
        </ActionIcon>
      </Menu.Target>
      <Menu.Dropdown>
        {!isDirectory && (
          <Menu.Item leftSection={<Download size={14} />} onClick={onDownload}>
            Download
          </Menu.Item>
        )}
        {!isDirectory && (
          <Tooltip label={presignUnavailableReason} disabled={!presignUnavailableReason} multiline w={260}>
            <Menu.Item
              leftSection={<Share2 size={14} />}
              onClick={onCopyUrl}
              disabled={Boolean(presignUnavailableReason)}
            >
              Copy URL
            </Menu.Item>
          </Tooltip>
        )}
        {!isDirectory && canPreview && (
          <Menu.Item leftSection={<Eye size={14} />} onClick={onPreview}>
            Preview
          </Menu.Item>
        )}
        {onMove && (
          <Tooltip label={deletionReason ?? MOVE_DISABLED} disabled={!disabled}>
            <Menu.Item
              leftSection={<FolderInput size={14} />}
              onClick={onMove}
              disabled={disabled}
            >
              Move to…
            </Menu.Item>
          </Tooltip>
        )}
        <Tooltip label={deletionReason ?? DELETION_DISABLED} disabled={!disabled}>
        <Menu.Item
          color="red"
          leftSection={<Trash2 size={14} />}
          onClick={onDelete}
          disabled={disabled}
        >
          Delete
        </Menu.Item>
        </Tooltip>
      </Menu.Dropdown>
    </Menu>
  );
}
