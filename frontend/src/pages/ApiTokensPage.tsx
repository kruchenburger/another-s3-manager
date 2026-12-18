import { useState } from "react";
import { Alert, Button, Group, Stack, Text, Title, Tooltip } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { Plus } from "lucide-react";
import { useMyTokens } from "@/features/tokens/hooks/useMyTokens";
import { useCreateMyToken } from "@/features/tokens/hooks/useCreateToken";
import { useDeleteMyToken } from "@/features/tokens/hooks/useDeleteToken";
import { useUpdateMyToken } from "@/features/tokens/hooks/useUpdateToken";
import { useMe } from "@/features/auth/hooks/useMe";
import { useConnectedApps } from "@/features/oauth/hooks/useConnectedApps";
import { accessLabel } from "@/features/oauth/oauthCopy";
import { useDisconnectApp } from "@/features/oauth/hooks/useDisconnectApp";
import { ConnectedAppsTable } from "@/components/ConnectedApps/ConnectedAppsTable";
import { PersonalTokensBanner } from "@/components/Tokens/PersonalTokensBanner";
import { TokensTable } from "@/components/Tokens/TokensTable";
import { CreateTokenDrawer } from "@/components/Tokens/CreateTokenDrawer";
import { TokenEditDrawer } from "@/components/Tokens/TokenEditDrawer";
import { TokenPlaintextModal } from "@/components/Tokens/TokenPlaintextModal";
import { ConfirmDeleteModal } from "@/components/Confirm/ConfirmDeleteModal";
import { QueryErrorState } from "@/components/QueryErrorState/QueryErrorState";
import { notifications } from "@mantine/notifications";
import { runWithToasts } from "@/utils/mutationToast";
import { getErrorMessage } from "@/utils/apiError";
import { formatLocaleDateTime } from "@/utils/formatDate";
import type {
  ApiToken,
  ApiTokenWithPlaintext,
  ConnectedApp,
  CreateTokenPayload,
} from "@/types/api";

export function ApiTokensPage() {
  const { data, isLoading, error } = useMyTokens();
  const createMutation = useCreateMyToken();
  const deleteMutation = useDeleteMyToken();
  const updateMutation = useUpdateMyToken();
  const { data: me } = useMe();
  const connectedApps = useConnectedApps();
  const disconnectMutation = useDisconnectApp();

  const [createOpen, create] = useDisclosure(false);
  const [plaintextResult, setPlaintextResult] = useState<ApiTokenWithPlaintext | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ApiToken | null>(null);
  const [editTarget, setEditTarget] = useState<ApiToken | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<ConnectedApp | null>(null);

  const tokens = data?.tokens ?? [];
  const apps = connectedApps.data?.apps ?? [];
  const connectApps = me?.mcp?.connect_apps === true;
  const personalTokensAllowed = me?.mcp?.personal_tokens !== false;
  // Shown while connecting is on, and while earlier connections are still listed.
  const showConnectedApps = connectApps || apps.length > 0;

  function handleCreate(payload: CreateTokenPayload) {
    // Use mutate directly to capture the token plaintext from onSuccess data.
    createMutation.mutate(payload, {
      onSuccess: (token) => {
        notifications.show({ title: "Success", message: "Token created", color: "green" });
        create.close();
        setPlaintextResult(token);
      },
      onError: (e) => {
        notifications.show({
          title: "Error",
          message: getErrorMessage(e),
          color: "red",
          autoClose: false,
        });
      },
    });
  }

  function handleDisconnect() {
    if (!disconnectTarget) return;
    runWithToasts(
      disconnectMutation,
      disconnectTarget.id,
      `Disconnected "${disconnectTarget.client_name}"`,
      () => setDisconnectTarget(null),
    );
  }

  function handleRevoke() {
    if (!revokeTarget) return;
    runWithToasts(
      deleteMutation,
      revokeTarget.id,
      `Token "${revokeTarget.name}" revoked`,
      () => {
        setRevokeTarget(null);
      },
    );
  }

  return (
    <Stack gap="md">
        {error ? (
          <QueryErrorState error={error} title="Couldn't load tokens" />
        ) : (
          <>
            <Group justify="space-between">
              <Title order={2}>MCP tokens</Title>
              <Tooltip
                label="Personal tokens are turned off for your account"
                disabled={personalTokensAllowed}
              >
                {/* A disabled button gets no pointer events: the span carries the tooltip. */}
                <span style={{ display: "inline-block" }} tabIndex={personalTokensAllowed ? -1 : 0}>
                  <Button
                    leftSection={<Plus size={16} />}
                    onClick={create.open}
                    disabled={!personalTokensAllowed}
                  >
                    Create token
                  </Button>
                </span>
              </Tooltip>
            </Group>
            <Text size="sm" c="dimmed">
              {connectApps ? (
                <>
                  Let AI apps such as Claude Code or Cursor work with your files through this
                  server's <Text span ff="monospace">/mcp</Text> address. Connect an app by
                  approving it in the browser
                  {personalTokensAllowed
                    ? ", or create a personal token for an app or script that can't sign in."
                    : "."}
                </>
              ) : (
                <>
                  Use these tokens to authorize AI agents (Claude Desktop, Cursor, etc.) at the{" "}
                  <Text span ff="monospace">/mcp</Text> endpoint. They do <strong>not</strong>{" "}
                  grant access to the web API — that uses your session cookie.
                </>
              )}
            </Text>
            {!personalTokensAllowed && <PersonalTokensBanner connectApps={connectApps} />}
            {showConnectedApps && (
              <Stack gap="xs">
                <Title order={3}>Connected apps</Title>
                <Text size="sm" c="dimmed">
                  MCP apps you approved in the browser with your sign-in. They act as you,
                  with your current roles. Disconnect one to cut its access right away.
                </Text>
                {!connectApps && (
                  <Alert color="yellow">
                    Connecting apps is turned off on this server, so these apps can't
                    reach it right now.
                  </Alert>
                )}
                {connectedApps.error ? (
                  <Alert color="red" title="Couldn't load connected apps">
                    {getErrorMessage(connectedApps.error)}
                  </Alert>
                ) : (
                  <ConnectedAppsTable
                    apps={apps}
                    loading={connectedApps.isLoading}
                    onDisconnect={(app) => setDisconnectTarget(app)}
                  />
                )}
                {me?.is_admin && (
                  <Text size="xs" c="dimmed">
                    This list shows your own apps. To disconnect every app of another
                    user, disable their account and enable it again.
                  </Text>
                )}
                <Title order={3} mt="md">
                  Personal tokens
                </Title>
              </Stack>
            )}
            {data && (
              <Text size="sm" c="dimmed">
                Used {data.used} of {data.limit} token slots
              </Text>
            )}
            {!isLoading && (
              <TokensTable
                tokens={tokens}
                turnedOff={!personalTokensAllowed}
                onRevoke={(t) => setRevokeTarget(t)}
                onEdit={(t) => setEditTarget(t)}
              />
            )}
          </>
        )}
      <CreateTokenDrawer
        opened={createOpen}
        onClose={create.close}
        onSubmit={handleCreate}
        loading={createMutation.isPending}
        used={data?.used ?? 0}
        limit={data?.limit ?? 10}
      />

      {plaintextResult && (
        <TokenPlaintextModal
          opened
          onClose={() => setPlaintextResult(null)}
          plaintext={plaintextResult.token_plaintext}
        />
      )}

      <ConfirmDeleteModal
        opened={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={handleRevoke}
        items={revokeTarget ? [`token "${revokeTarget.name}"`] : []}
        loading={deleteMutation.isPending}
      />

      <ConfirmDeleteModal
        opened={disconnectTarget !== null}
        onClose={() => setDisconnectTarget(null)}
        onConfirm={handleDisconnect}
        items={disconnectTarget ? [disconnectTarget.client_name] : []}
        loading={disconnectMutation.isPending}
        title="Disconnect app"
        confirmLabel="Disconnect"
        message={
          disconnectTarget && (
            <>
              Disconnect{" "}
              <Text span fw={600}>
                {disconnectTarget.client_name}
              </Text>
              , connected {formatLocaleDateTime(disconnectTarget.created_at)} with{" "}
              {accessLabel(disconnectTarget.access).toLowerCase()} access? This connection loses
              access right away. To use it again, connect it again from the app.
            </>
          )
        }
      />

      <TokenEditDrawer
        opened={editTarget !== null}
        onClose={() => setEditTarget(null)}
        loading={updateMutation.isPending}
        token={editTarget}
        onSubmit={(payload) => {
          if (!editTarget) return;
          runWithToasts(
            updateMutation,
            { id: editTarget.id, payload },
            "Token updated",
            () => setEditTarget(null),
          );
        }}
      />
    </Stack>
  );
}
