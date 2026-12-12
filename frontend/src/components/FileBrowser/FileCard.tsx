import { useState } from "react";
import { Card, Checkbox, Group, Text } from "@mantine/core";
import { formatBytes } from "@/utils/formatBytes";
import { getFileIcon } from "@/utils/fileIcon";
import { useConfig } from "@/hooks/useConfig";
import { getPreviewType } from "@/utils/filePreview";
import { usePresignedUrl } from "@/features/files/hooks/usePresignedUrl";
import { buildDownloadUrl } from "@/features/files/api/filesApi";
import { joinPath } from "@/utils/pathUtils";
import { FileActions } from "./FileActions";
import { STAGGER_ROW_LIMIT } from "./FileRow";
import classes from "./FileBrowser.module.css";
import type { InternalFileDrag } from "@/features/files/hooks/useInternalFileDrag";
import { entryItem } from "@/features/files/utils/folderOperations";
import type { FileEntry } from "@/types/api";

// IMAGE_RE and VIDEO_RE drive the grid thumbnail (presigned <img>/<video>),
// which is a SEPARATE concern from the eye-icon preview button.
const IMAGE_RE = /\.(png|jpe?g|gif|webp|svg)$/i;
const VIDEO_RE = /\.(mp4|webm|mov)$/i;

type PreviewKind = "image" | "video" | "other";

function categorizePreview(name: string): PreviewKind {
  if (IMAGE_RE.test(name)) return "image";
  if (VIDEO_RE.test(name)) return "video";
  return "other";
}

interface FileCardProps {
  file: FileEntry;
  index: number;
  selected: boolean;
  identity?: string;
  drag?: InternalFileDrag;
  onMove?: (id: string) => void;
  /** `shiftKey` lets the parent implement range-select on Shift+click. */
  onToggleSelect: (name: string, shiftKey: boolean) => void;
  onNavigate: (folderName: string) => void;
  onDownload: (name: string) => void;
  onCopyUrl: (name: string) => void;
  onCopyUrlWithTtl?: (name: string, ttlSeconds: number) => void;
  onPreview: (name: string) => void;
  onDelete: (name: string) => void;
  disableDeletion?: boolean;
  deletionReason?: string;
  /** Why temporary links are off for this role (SSE-C); null/undefined when they work. */
  presignUnavailableReason?: string | null;
  bucket: string;
  roleId: string;
  /** Current folder prefix (without trailing slash). */
  path: string;
  /** Server default presigned TTL (seconds) — forwarded to FileActions. */
  defaultTtl?: number;
  /** Configured max presigned TTL (seconds) — forwarded to FileActions. */
  maxTtl?: number;
}

export function FileCard({
  file,
  index,
  selected,
  identity,
  drag,
  onMove,
  onToggleSelect,
  onNavigate,
  onDownload,
  onCopyUrl,
  onCopyUrlWithTtl,
  onPreview,
  onDelete,
  disableDeletion = true,
  deletionReason,
  presignUnavailableReason,
  bucket,
  roleId,
  path,
  defaultTtl,
  maxTtl,
}: FileCardProps) {
  const actionId = identity ?? file.name;
  const dragProps = drag?.row(entryItem(path, file));
  const { data: config } = useConfig();
  const canPreview =
    !file.is_directory &&
    getPreviewType(file.name, config?.preview_text_extensions ?? []) !== null;
  const kind = file.is_directory ? "other" : categorizePreview(file.name);
  const fullPath = joinPath(path, file.name);
  const thumbnail =
    !file.is_directory && (kind === "image" || kind === "video");
  // A role without temporary links (SSE-C) shows thumbnails through the same-origin
  // download route: <img>/<video> carry the session cookie and ignore its attachment header.
  const presigned = usePresignedUrl(
    bucket,
    roleId,
    fullPath,
    thumbnail && !presignUnavailableReason,
  );
  const mediaUrl = presignUnavailableReason
    ? buildDownloadUrl(bucket, roleId, fullPath)
    : presigned.data?.url;
  const [mediaError, setMediaError] = useState(false);
  // Stagger only the first screenful; later / lazy-revealed cards appear instantly.
  const animateIn = index < STAGGER_ROW_LIMIT;
  // Per-type icon + tint for the folder and non-thumbnail branches below.
  const { Icon: TypeIcon, color: iconColor } = getFileIcon(
    file.name,
    file.is_directory,
  );

  return (
    <Card
      {...dragProps}
      // Grid density is deliberate: FileGrid's virtualizer assumes this
      // card's rendered height (ROW_HEIGHT). Pin the pre-airify padding so
      // the theme-level Card padding bump (md -> lg) can't reflow the grid.
      padding="md"
      className={
        animateIn ? `${classes.row} ${classes.animateIn}` : classes.row
      }
      style={
        {
          ...(animateIn ? { "--row-index": index } : {}),
          position: "relative",
          cursor:
            dragProps?.["data-move-target"] === "invalid"
              ? "not-allowed"
              : file.is_directory
                ? "pointer"
                : "default",
        } as React.CSSProperties
      }
      onClick={() => file.is_directory && onNavigate(file.name)}
    >
      <Group justify="space-between" wrap="nowrap" mb="sm">
        <Checkbox
          checked={selected}
          onChange={(e) => {
            // See FileRow.tsx for the same cast — React.ChangeEvent's
            // nativeEvent type doesn't expose shiftKey.
            const native = e.nativeEvent as MouseEvent | KeyboardEvent;
            onToggleSelect(actionId, native.shiftKey ?? false);
          }}
          // Shift+click extends the browser's native text selection across the
          // cards being range-selected, which looks broken. Suppress only the
          // shift case so plain (no-shift) selection of filenames still works
          // for copy.
          onMouseDown={(e) => {
            if (e.shiftKey) e.preventDefault();
          }}
          onClick={(e) => e.stopPropagation()}
          aria-label={`Select ${file.name}`}
        />
        <div className={classes.actions} onClick={(e) => e.stopPropagation()}>
          <FileActions
            isDirectory={file.is_directory}
            canPreview={canPreview}
            filename={file.name}
            onDownload={() => onDownload(actionId)}
            onCopyUrl={() => onCopyUrl(actionId)}
            onCopyUrlWithTtl={
              onCopyUrlWithTtl
                ? (ttl) => onCopyUrlWithTtl(actionId, ttl)
                : undefined
            }
            onPreview={() => onPreview(actionId)}
            onMove={onMove ? () => onMove(actionId) : undefined}
            onDelete={() => onDelete(actionId)}
            disabled={disableDeletion}
            deletionReason={deletionReason ?? undefined}
            presignUnavailableReason={presignUnavailableReason}
            defaultTtl={defaultTtl}
            maxTtl={maxTtl}
          />
        </div>
      </Group>
      {/* Central preview/icon area. mih matches the max thumbnail size
          (120px in FileBrowser.module.css) so every card in a grid row
          reserves the same vertical space whether it shows a 120px image
          thumbnail, a 64px Lucide icon, or nothing yet (presigned URL
          still loading). Without matching mih, folders/icon-fallback
          cards looked compact while neighbouring thumbnail cards were
          tall — visible layout drift in mixed grid rows.

          Icons stay at 64px (not 120px): Lucide line icons render best
          at small/medium sizes; 120px would make them look like
          oversized stickers. Centering inside the 120px box keeps the
          visual centerline consistent across all card types. */}
      <Group justify="center" align="center" mb="sm" mih={120}>
        {file.is_directory ? (
          <TypeIcon size={64} style={{ color: iconColor }} />
        ) : kind === "image" && mediaUrl && !mediaError ? (
          <img
            src={mediaUrl}
            alt={file.name}
            loading="lazy"
            decoding="async"
            onError={() => setMediaError(true)}
            className={classes.thumbnail}
          />
        ) : kind === "video" && mediaUrl && !mediaError ? (
          <video
            src={mediaUrl}
            preload="metadata"
            muted
            playsInline
            onError={() => setMediaError(true)}
            className={classes.thumbnail}
          />
        ) : (
          <TypeIcon size={64} style={{ color: iconColor }} />
        )}
      </Group>
      <Text size="sm" ta="center" lineClamp={1} title={file.name}>
        {file.name}
      </Text>
      {!file.is_directory && (
        <Text size="xs" c="dimmed" ta="center">
          {formatBytes(file.size)}
        </Text>
      )}
    </Card>
  );
}
