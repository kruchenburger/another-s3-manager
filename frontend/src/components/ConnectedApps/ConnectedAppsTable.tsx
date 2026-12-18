import {
  ActionIcon,
  Badge,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  Tooltip,
} from "@mantine/core";
import { Unplug } from "lucide-react";
import {
  clientLabel,
  destinationLabel,
  revokedReasonText,
} from "@/features/oauth/oauthCopy";
import { formatAbsolute, formatRelative } from "@/utils/formatDate";
import type { ConnectedApp } from "@/types/api";
import classes from "@/components/rowActions.module.css";

interface ConnectedAppsTableProps {
  apps: ConnectedApp[];
  loading?: boolean;
  onDisconnect: (app: ConnectedApp) => void;
}

/** The user's MCP apps connected through sign-in; mirrors TokensTable (spec 9). */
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
    <Table striped highlightOnHover withTableBorder>
      <Table.Thead>
        <Table.Tr>
          <Table.Th>App</Table.Th>
          <Table.Th>Access goes to</Table.Th>
          <Table.Th>Access</Table.Th>
          <Table.Th>Connected</Table.Th>
          <Table.Th>Last used</Table.Th>
          <Table.Th>Expires</Table.Th>
          <Table.Th>Status</Table.Th>
          <Table.Th aria-label="Actions" />
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {apps.map((app) => {
          // The server's effective state (the same check every use runs).
          const status = app.status;
          const active = status === "active";
          // A paused app is kept and can still be cut off before OAuth comes back.
          const canDisconnect = active || status === "paused";
          return (
            <Table.Tr key={app.id} c={active ? undefined : "dimmed"} className={classes.row}>
              <Table.Td>
                <Stack gap={0}>
                  <Text size="sm" style={canDisconnect ? undefined : { textDecoration: "line-through" }}>
                    {app.client_name}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {clientLabel(app)}
                  </Text>
                </Stack>
              </Table.Td>
              <Table.Td>{destinationLabel(app.redirect_host)}</Table.Td>
              <Table.Td>
                {app.access === "read_write" ? (
                  <Badge color="orange" variant="light">
                    Read &amp; write
                  </Badge>
                ) : (
                  <Badge color="gray" variant="light">
                    Read only
                  </Badge>
                )}
              </Table.Td>
              <Table.Td>
                <Tooltip label={formatAbsolute(app.created_at)}>
                  <span>{formatRelative(app.created_at)}</span>
                </Tooltip>
              </Table.Td>
              <Table.Td>
                <Tooltip label={formatAbsolute(app.last_used_at)} disabled={!app.last_used_at}>
                  <span>{formatRelative(app.last_used_at)}</span>
                </Tooltip>
              </Table.Td>
              <Table.Td>
                {status === "ended" ? (
                  "—"
                ) : (
                  <Tooltip label={formatAbsolute(app.expires_at)}>
                    <span>{formatRelative(app.expires_at)}</span>
                  </Tooltip>
                )}
              </Table.Td>
              <Table.Td>
                {status === "active" && <Badge color="green">Active</Badge>}
                {status === "expired" && <Badge color="gray">Expired</Badge>}
                {status === "paused" && (
                  <Stack gap={2}>
                    <Badge color="yellow">Paused</Badge>
                    <Text size="xs" c="dimmed">
                      {revokedReasonText(app.ended_reason)}
                    </Text>
                  </Stack>
                )}
                {status === "ended" && (
                  <Stack gap={2}>
                    <Badge color="gray">Ended</Badge>
                    <Text size="xs" c="dimmed">
                      {revokedReasonText(app.ended_reason ?? app.revoked_reason)}
                    </Text>
                  </Stack>
                )}
              </Table.Td>
              <Table.Td>
                {canDisconnect && (
                  <Group gap="xs" wrap="nowrap" className={classes.actions}>
                    <ActionIcon
                      variant="subtle"
                      color="red"
                      aria-label={`Disconnect ${app.client_name}`}
                      onClick={() => onDisconnect(app)}
                    >
                      <Unplug size={16} />
                    </ActionIcon>
                  </Group>
                )}
              </Table.Td>
            </Table.Tr>
          );
        })}
      </Table.Tbody>
    </Table>
  );
}
