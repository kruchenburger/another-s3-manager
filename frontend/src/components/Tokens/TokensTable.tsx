import { ActionIcon, Text, Tooltip } from "@mantine/core";
import { Check, Pencil, Trash2 } from "lucide-react";
import { RecordBadge } from "@/components/RecordTable/RecordBadge";
import { RecordTable, type RecordColumn } from "@/components/RecordTable/RecordTable";
import { formatBytes } from "@/utils/formatBytes";
import { formatAbsolute, formatRelative } from "@/utils/formatDate";
import type { ApiToken, ApiTokenWithOwner } from "@/types/api";

type Token = ApiToken | ApiTokenWithOwner;

interface TokensTableProps {
  tokens: Token[];
  showOwner?: boolean;
  /** The server refuses these tokens by policy: a token that is not revoked reads "Turned off". */
  turnedOff?: boolean;
  onRevoke: (token: ApiToken) => void;
  /** Optional. When provided, renders a Pencil ActionIcon next to Revoke. */
  onEdit?: (token: ApiToken) => void;
}

function tokenColumns(showOwner: boolean, turnedOff: boolean): RecordColumn<Token>[] {
  return [
    {
      header: "Name",
      cell: (t) => (
        <Text span inherit td={t.revoked_at ? "line-through" : undefined}>
          {t.name}
        </Text>
      ),
    },
    ...(showOwner
      ? [{ header: "Owner", cell: (t: Token) => (t as ApiTokenWithOwner).owner_username }]
      : []),
    {
      header: "Created",
      cell: (t) => (
        <Tooltip label={formatAbsolute(t.created_at)}>
          <span>{formatRelative(t.created_at)}</span>
        </Tooltip>
      ),
    },
    {
      header: "Last used",
      cell: (t) =>
        t.revoked_at ? (
          <Text size="sm" c="dimmed">
            Revoked {formatRelative(t.revoked_at)}
          </Text>
        ) : (
          <Tooltip label={formatAbsolute(t.last_used_at)} disabled={!t.last_used_at}>
            <span>{formatRelative(t.last_used_at)}</span>
          </Tooltip>
        ),
    },
    {
      header: "Read-only",
      cell: (t) => (t.is_read_only ? <Check size={16} aria-label="read-only" /> : "—"),
    },
    { header: "Max read", cell: (t) => formatBytes(t.max_read_bytes) },
    {
      header: "Status",
      cell: (t) => {
        if (t.revoked_at) return <RecordBadge color="gray">Revoked</RecordBadge>;
        if (turnedOff) {
          return (
            <RecordBadge color="yellow" variant="light">
              Turned off
            </RecordBadge>
          );
        }
        return <RecordBadge color="green">Active</RecordBadge>;
      },
    },
  ];
}

export function TokensTable({
  tokens,
  showOwner = false,
  turnedOff = false,
  onRevoke,
  onEdit,
}: TokensTableProps) {
  if (tokens.length === 0) {
    return <Text c="dimmed">No tokens.</Text>;
  }

  return (
    <RecordTable
      records={tokens}
      getKey={(t) => t.id}
      columns={tokenColumns(showOwner, turnedOff)}
      minWidth={600}
      isDimmed={(t) => !!t.revoked_at}
      revealActionsOnHover
      actions={(t) =>
        t.revoked_at ? null : (
          <>
            {onEdit && (
              <ActionIcon
                variant="subtle"
                aria-label={`Edit ${t.name}`}
                onClick={() => onEdit(t)}
              >
                <Pencil size={16} />
              </ActionIcon>
            )}
            <ActionIcon
              variant="subtle"
              color="red"
              aria-label={`Revoke ${t.name}`}
              onClick={() => onRevoke(t)}
            >
              <Trash2 size={16} />
            </ActionIcon>
          </>
        )
      }
    />
  );
}
