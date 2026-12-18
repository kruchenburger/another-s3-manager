import { Button, Group, Loader, Stack, Text, Tooltip } from "@mantine/core";
import { RecordBadge } from "@/components/RecordTable/RecordBadge";
import { RecordTable, type RecordColumn } from "@/components/RecordTable/RecordTable";
import {
  accessLabel,
  clientLabel,
  destinationLabel,
  revokedReasonText,
} from "@/features/oauth/oauthCopy";
import { formatAbsolute, formatLocaleDateTime, formatRelative } from "@/utils/formatDate";
import type { ConnectedApp } from "@/types/api";

interface ConnectedAppsTableProps {
  apps: ConnectedApp[];
  loading?: boolean;
  onDisconnect: (app: ConnectedApp) => void;
}

// `status` is the server's effective state (the same check every use runs).
// A paused app is kept and can still be cut off before OAuth comes back.
function canDisconnect(app: ConnectedApp): boolean {
  return app.status === "active" || app.status === "paused";
}

const COLUMNS: RecordColumn<ConnectedApp>[] = [
  {
    header: "App",
    cell: (app) => (
      <Stack gap={0}>
        <Text size="sm" fw="inherit" td={canDisconnect(app) ? undefined : "line-through"}>
          {app.client_name}
        </Text>
        <Text size="xs" c="dimmed" fw={400}>
          {clientLabel(app)}
        </Text>
      </Stack>
    ),
  },
  { header: "Access goes to", cell: (app) => destinationLabel(app.redirect_host) },
  {
    header: "Access",
    cell: (app) => (
      <RecordBadge color={app.access === "read_write" ? "orange" : "gray"} variant="light">
        {accessLabel(app.access)}
      </RecordBadge>
    ),
  },
  {
    header: "Connected",
    cell: (app) => (
      <Tooltip label={formatAbsolute(app.created_at)}>
        <span>{formatRelative(app.created_at)}</span>
      </Tooltip>
    ),
  },
  {
    header: "Last used",
    cell: (app) => (
      <Tooltip label={formatAbsolute(app.last_used_at)} disabled={!app.last_used_at}>
        <span>{formatRelative(app.last_used_at)}</span>
      </Tooltip>
    ),
  },
  {
    // The moment itself: "in 6 days" understates a 7-day connection from its first minute.
    header: "Expires",
    cell: (app) => (app.status === "ended" ? "—" : formatLocaleDateTime(app.expires_at)),
  },
  {
    header: "Status",
    cell: (app) => {
      if (app.status === "active") return <RecordBadge color="green">Active</RecordBadge>;
      if (app.status === "expired") return <RecordBadge color="gray">Expired</RecordBadge>;
      const paused = app.status === "paused";
      return (
        <Stack gap={2}>
          <RecordBadge color={paused ? "yellow" : "gray"}>
            {paused ? "Paused" : "Ended"}
          </RecordBadge>
          <Text size="xs" c="dimmed">
            {revokedReasonText(app.ended_reason ?? app.revoked_reason)}
          </Text>
        </Stack>
      );
    },
  },
];

/** The user's MCP apps connected through sign-in, in the server's order (spec 9). */
export function ConnectedAppsTable({
  apps,
  loading = false,
  onDisconnect,
}: ConnectedAppsTableProps) {
  if (loading) {
    return (
      <Group gap="sm" aria-busy="true" aria-live="polite">
        <Loader size="sm" />
        <Text size="sm" c="dimmed">
          Loading connected apps…
        </Text>
      </Group>
    );
  }
  if (apps.length === 0) {
    return (
      <Text c="dimmed">
        No connected apps. Add this server's MCP address to your app, then approve it in the
        browser.
      </Text>
    );
  }

  return (
    <RecordTable
      records={apps}
      getKey={(app) => app.id}
      columns={COLUMNS}
      minWidth={760}
      isDimmed={(app) => app.status !== "active"}
      actions={(app) =>
        canDisconnect(app) ? (
          <Button
            variant="subtle"
            color="red"
            // The subtle variant's own dark-scheme text is nearly white; keep it readably red.
            c="light-dark(var(--mantine-color-red-9), var(--mantine-color-red-3))"
            size="compact-sm"
            flex="none"
            aria-label={`Disconnect ${app.client_name}`}
            onClick={() => onDisconnect(app)}
          >
            Disconnect
          </Button>
        ) : null
      }
    />
  );
}
