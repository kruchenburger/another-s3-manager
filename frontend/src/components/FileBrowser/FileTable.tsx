import { type RefObject } from "react";
import { Box, Checkbox, Table, UnstyledButton } from "@mantine/core";
import { ChevronDown, ChevronUp } from "lucide-react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { entryIdentity } from "@/features/files/utils/folderOperations";
import type { InternalFileDrag } from "@/features/files/hooks/useInternalFileDrag";
import type { FileEntry } from "@/types/api";
import { type SortColumn, type SortState } from "@/utils/sortEntries";
import { FileRow } from "./FileRow";
import { useNearEndAutoLoad } from "./useNearEndAutoLoad";
import classes from "./FileBrowser.module.css";

interface FileTableProps {
  files: FileEntry[];
  selected: Set<string>;
  drag?: InternalFileDrag;
  onMove?: (id: string) => void;
  path?: string;
  onToggleSelect: (name: string, shiftKey: boolean) => void;
  onToggleSelectAll: () => void;
  onNavigate: (name: string) => void;
  onDownload: (name: string) => void;
  onCopyUrl: (name: string) => void;
  onCopyUrlWithTtl?: (name: string, ttlSeconds: number) => void;
  onPreview: (name: string) => void;
  onDelete: (name: string) => void;
  disableDeletion?: boolean;
  deletionReason?: string;
  /** Why temporary links are off for this role (SSE-C); null/undefined when they work. */
  presignUnavailableReason?: string | null;
  /** Server default presigned TTL (seconds) — forwarded to FileRow → FileActions. */
  defaultTtl?: number;
  /** Configured max presigned TTL (seconds) — forwarded to FileRow → FileActions. */
  maxTtl?: number;
  /** The FileBrowser internal scroll container the virtualizer measures. */
  scrollRef: RefObject<HTMLDivElement | null>;
  /** lazy && truncated && !isFetchingNextPage && !searching (computed by parent). */
  autoLoadEnabled: boolean;
  /** Fetch the next server chunk. */
  onLoadMore: () => void;
  /** Active sort rendered in the headers (chevron + aria-sort). */
  sortState: SortState;
  /** Header click → request a sort on that column. FileBrowser derives the
   *  next SortState (flip/switch) and applies the truncated-level gate. */
  onSortColumn: (column: SortColumn) => void;
  /** True while a fetch/drain is in flight — disables the sort header buttons
   *  so a click can't be silently swallowed by the truncated-level gate (a
   *  drain that can't start because a fetch is already running resolves
   *  `false` with no visible feedback). Optional, defaults to false. */
  sortDisabled?: boolean;
}

// Fixed row height (px). Matches Table verticalSpacing="xs" single-line rows.
// The explicit verticalSpacing="xs" below is deliberate: the theme default
// moved to "sm" (airify), but this table is virtualized against ROW_HEIGHT —
// change both together or rows will overlap/gap.
const ROW_HEIGHT = 44;

// Virtualization spacer cells use colSpan={1} ON PURPOSE: a colSpan larger
// than the number of VISIBLE columns (Size/Modified hide below sm) makes
// the fixed-layout table mint phantom columns that swallow the Name width.
// The spacer only needs to set row height — one borderless cell suffices.

function ariaSortFor(
  sortState: SortState,
  column: SortColumn,
): "ascending" | "descending" | "none" {
  if (sortState.column !== column) return "none";
  return sortState.direction === "asc" ? "ascending" : "descending";
}

function SortHeaderButton({
  label,
  column,
  sortState,
  onSortColumn,
  disabled,
}: {
  label: string;
  column: SortColumn;
  sortState: SortState;
  onSortColumn: (column: SortColumn) => void;
  disabled?: boolean;
}) {
  const active = sortState.column === column;
  const Chevron = sortState.direction === "asc" ? ChevronUp : ChevronDown;
  return (
    <UnstyledButton
      className={classes.sortHeader}
      onClick={() => onSortColumn(column)}
      aria-label={`Sort by ${label.toLowerCase()}`}
      disabled={disabled}
    >
      {label}
      {active && <Chevron size={14} aria-hidden />}
    </UnstyledButton>
  );
}

export function FileTable({
  files,
  selected,
  drag,
  onMove,
  path = "",
  onToggleSelect,
  onToggleSelectAll,
  onNavigate,
  onDownload,
  onCopyUrl,
  onCopyUrlWithTtl,
  onPreview,
  onDelete,
  disableDeletion = true,
  deletionReason,
  presignUnavailableReason,
  defaultTtl,
  maxTtl,
  scrollRef,
  autoLoadEnabled,
  onLoadMore,
  sortState,
  onSortColumn,
  sortDisabled = false,
}: FileTableProps) {
  const allSelected =
    files.length > 0 &&
    files.every((f) => selected.has(entryIdentity(path, f)));
  const someSelected =
    files.some((f) => selected.has(entryIdentity(path, f))) && !allSelected;

  const virtualizer = useVirtualizer({
    count: files.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 8,
  });

  useNearEndAutoLoad(virtualizer, files.length, autoLoadEnabled, onLoadMore);

  const virtualRows = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = virtualRows.length ? virtualRows[0].start : 0;
  const paddingBottom = virtualRows.length
    ? totalSize - virtualRows[virtualRows.length - 1].end
    : 0;

  return (
    // No Mantine `striped` prop: it stripes by DOM `:nth-child`, which is wrong
    // under virtualization — the variable-height top spacer <tr> plus the
    // shifting render window flip every row's nth-child parity as you scroll (and
    // all at once when a chunk appends), so the zebra bands visibly flicker.
    // FileRow stripes itself by absolute row index instead (stable per row).
    // layout="fixed": all columns except Name have explicit widths, so Name
    // gets the remainder and long names can ellipsize (FileRow truncates
    // them). With auto layout a nowrap name would stretch the column and
    // overflow the scroll container horizontally on narrow screens.
    <Table verticalSpacing="xs" layout="fixed">
      <Table.Thead className={classes.stickyHead}>
        <Table.Tr>
          <Table.Th style={{ width: 40 }}>
            <Checkbox
              checked={allSelected}
              indeterminate={someSelected}
              onChange={onToggleSelectAll}
              aria-label="Select all"
            />
          </Table.Th>
          <Table.Th aria-sort={ariaSortFor(sortState, "name")}>
            <SortHeaderButton
              label="Name"
              column="name"
              sortState={sortState}
              onSortColumn={onSortColumn}
              disabled={sortDisabled}
            />
          </Table.Th>
          {/* Hidden below sm (with the matching FileRow cells): their fixed
              widths would starve the Name column on phones under
              layout="fixed". */}
          <Table.Th
            visibleFrom="sm"
            style={{ width: 100 }}
            aria-sort={ariaSortFor(sortState, "size")}
          >
            <SortHeaderButton
              label="Size"
              column="size"
              sortState={sortState}
              onSortColumn={onSortColumn}
              disabled={sortDisabled}
            />
          </Table.Th>
          <Table.Th
            visibleFrom="sm"
            style={{ width: 160 }}
            aria-sort={ariaSortFor(sortState, "modified")}
          >
            <SortHeaderButton
              label="Modified"
              column="modified"
              sortState={sortState}
              onSortColumn={onSortColumn}
              disabled={sortDisabled}
            />
          </Table.Th>
          <Table.Th className={classes.actionsCol}>
            {/* The label doesn't fit the 56px mobile column and painted past
                the viewport edge; the ⋮ triggers are self-explanatory there. */}
            <Box component="span" visibleFrom="sm">
              Actions
            </Box>
          </Table.Th>
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {paddingTop > 0 && (
          <Table.Tr data-spacer aria-hidden>
            <Table.Td
              colSpan={1}
              style={{ height: paddingTop, padding: 0, border: 0 }}
            />
          </Table.Tr>
        )}
        {virtualRows.map((vrow) => {
          const file = files[vrow.index];
          return (
            <FileRow
              key={entryIdentity(path, file)}
              identity={entryIdentity(path, file)}
              drag={drag}
              onMove={onMove}
              path={path}
              file={file}
              index={vrow.index}
              selected={selected.has(entryIdentity(path, file))}
              onToggleSelect={onToggleSelect}
              onNavigate={onNavigate}
              onDownload={onDownload}
              onCopyUrl={onCopyUrl}
              onCopyUrlWithTtl={onCopyUrlWithTtl}
              onPreview={onPreview}
              onDelete={onDelete}
              disableDeletion={disableDeletion}
              deletionReason={deletionReason}
              presignUnavailableReason={presignUnavailableReason}
              defaultTtl={defaultTtl}
              maxTtl={maxTtl}
            />
          );
        })}
        {paddingBottom > 0 && (
          <Table.Tr data-spacer aria-hidden>
            <Table.Td
              colSpan={1}
              style={{ height: paddingBottom, padding: 0, border: 0 }}
            />
          </Table.Tr>
        )}
      </Table.Tbody>
    </Table>
  );
}
