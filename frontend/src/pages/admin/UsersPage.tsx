import {
  ActionIcon,
  Badge,
  Button,
  Group,
  Stack,
  Table,
  Title,
  Tooltip,
} from "@mantine/core";
import { KeyRound, Pencil, Plus, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useMe } from "@/features/auth/hooks/useMe";
import {
  useAdminUsers,
  useCreateUser,
  useDeleteUser,
  useResetUserPassword,
  useUpdateUser,
} from "@/features/admin/hooks/useAdminUsers";
import {
  UserDrawer,
  type UserDrawerCreatePayload,
  type UserDrawerEditPayload,
} from "@/components/Admin/UserDrawer";
import { ResetPasswordModal } from "@/components/Admin/ResetPasswordModal";
import { ConfirmDeleteModal } from "@/components/Confirm/ConfirmDeleteModal";
import { SSO_LINK_STATE_META } from "@/components/Admin/ssoLinkMeta";
import { EmptyState } from "@/components/EmptyState/EmptyState";
import { getErrorMessage } from "@/utils/apiError";
import { runWithToasts } from "@/utils/mutationToast";
import type { AdminUser } from "@/types/api";
import classes from "@/components/rowActions.module.css";

function ssoSignature(u: AdminUser): string {
  return JSON.stringify([
    u.auth_source,
    u.managed_by_sso ?? null,
    u.sso_waiting_first_login ?? null,
    u.sso_link ?? null,
    u.is_admin,
    u.allowed_roles,
  ]);
}

export function UsersPage() {
  const { data: me } = useMe();
  const { data: usersResponse, isLoading, error } = useAdminUsers();
  const createUser = useCreateUser();
  const updateUser = useUpdateUser();
  const deleteUser = useDeleteUser();
  const resetPwd = useResetUserPassword();

  const [drawerMode, setDrawerMode] = useState<"create" | "edit" | null>(null);
  const [editTarget, setEditTarget] = useState<AdminUser | undefined>();
  const [resetTarget, setResetTarget] = useState<AdminUser | undefined>();
  const [deleteTarget, setDeleteTarget] = useState<AdminUser | undefined>();
  // Remember the last open mode so the drawer keeps its layout during the
  // close-animation (~250ms) instead of flipping to "create" via the
  // `?? "create"` fallback in the JSX.
  const lastDrawerMode = useRef<"create" | "edit" | null>(null);
  useEffect(() => {
    if (drawerMode !== null) lastDrawerMode.current = drawerMode;
  }, [drawerMode]);

  // Keep the open drawer in step with the list after an SSO link action (here
  // or in another tab): close it when the shown account no longer exists (a
  // merge source), and take the fresh row when its sign-in state changed.
  // Other edits are left alone so a refetch never resets the form.
  useEffect(() => {
    if (drawerMode !== "edit" || !editTarget || !usersResponse) return;
    const fresh = usersResponse.users.find((u) => u.id === editTarget.id);
    if (!fresh) {
      setDrawerMode(null);
      setEditTarget(undefined);
      return;
    }
    if (ssoSignature(fresh) !== ssoSignature(editTarget)) setEditTarget(fresh);
  }, [usersResponse, drawerMode, editTarget]);

  if (isLoading) return null;

  if (error) {
    return (
      <EmptyState
        tone="warning"
        title="Couldn't load users"
        description={getErrorMessage(error)}
      />
    );
  }

  const users = usersResponse?.users ?? [];
  const availableRoles = usersResponse?.available_roles ?? [];
  const currentUsername = me?.username ?? "";

  const onCreateSubmit = (payload: UserDrawerCreatePayload): void => {
    const username = payload.username;
    runWithToasts(
      createUser,
      {
        username,
        password: payload.password,
        is_admin: payload.is_admin,
        allowed_roles: payload.allowed_roles,
        must_change_password: payload.must_change_password,
      },
      `User ${username} created`,
      () => setDrawerMode(null),
    );
  };

  const onEditSubmit = (payload: UserDrawerEditPayload): void => {
    const username = payload.username;
    runWithToasts(
      updateUser,
      {
        username,
        payload: {
          is_admin: payload.is_admin,
          ...(payload.is_disabled === undefined
            ? {}
            : { is_disabled: payload.is_disabled }),
          allowed_roles: payload.allowed_roles,
        },
      },
      `User ${username} updated`,
      () => {
        setDrawerMode(null);
        setEditTarget(undefined);
      },
    );
  };

  const onConfirmDelete = (): void => {
    if (!deleteTarget) return;
    const username = deleteTarget.username;
    runWithToasts(deleteUser, username, `User ${username} deleted`, () =>
      setDeleteTarget(undefined),
    );
  };

  const onResetSubmit = (
    newPassword: string,
    mustChangePassword: boolean,
  ): void => {
    if (!resetTarget) return;
    const username = resetTarget.username;
    runWithToasts(
      resetPwd,
      { username, newPassword, mustChangePassword },
      `Password reset for ${username}`,
      () => setResetTarget(undefined),
    );
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Title order={2}>Users</Title>
        <Button
          leftSection={<Plus size={16} />}
          onClick={() => {
            setEditTarget(undefined);
            setDrawerMode("create");
          }}
        >
          Add user
        </Button>
      </Group>

      <Table highlightOnHover striped="even">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Username</Table.Th>
            <Table.Th w={100}>Admin</Table.Th>
            <Table.Th>Source / status</Table.Th>
            <Table.Th>Roles</Table.Th>
            <Table.Th w={200}>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {users.map((u) => {
            const isSelf = u.username === currentUsername;
            return (
              <Table.Tr key={u.username} className={classes.row}>
                <Table.Td>{u.username}</Table.Td>
                <Table.Td>
                  {u.is_admin && <Badge color="mutedSlateBlue">admin</Badge>}
                </Table.Td>
                <Table.Td>
                  <Badge variant="light">
                    {u.auth_source === "oidc" ? "SSO" : "Local"}
                  </Badge>
                  {u.is_disabled && <Badge color="red">Disabled</Badge>}
                  {u.sso_link && SSO_LINK_STATE_META[u.sso_link.state].badge && (
                    <Badge
                      variant="outline"
                      size="sm"
                      color={SSO_LINK_STATE_META[u.sso_link.state].color}
                    >
                      {SSO_LINK_STATE_META[u.sso_link.state].badge}
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>
                  <Group gap={4}>
                    {u.allowed_roles.map((r) => (
                      <Badge key={r} variant="light" size="sm">
                        {r}
                      </Badge>
                    ))}
                    {u.missing_roles.map((r) => (
                      <Tooltip key={r} label="Role no longer exists">
                        <Badge
                          color="red"
                          variant="outline"
                          size="sm"
                          td="line-through"
                        >
                          {r}
                        </Badge>
                      </Tooltip>
                    ))}
                  </Group>
                </Table.Td>
                <Table.Td>
                  <Group gap={4} className={classes.actions}>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      disabled={isSelf || updateUser.isPending}
                      onClick={() =>
                        runWithToasts(
                          updateUser,
                          {
                            username: u.username,
                            payload: { is_disabled: !u.is_disabled },
                          },
                          `User ${u.username} ${u.is_disabled ? "enabled" : "disabled"}`,
                        )
                      }
                    >
                      {u.is_disabled ? "Enable" : "Disable"}
                    </Button>
                    <Tooltip label="Edit">
                      <ActionIcon
                        variant="subtle"
                        aria-label={`Edit ${u.username}`}
                        onClick={() => {
                          setEditTarget(u);
                          setDrawerMode("edit");
                        }}
                      >
                        <Pencil size={16} />
                      </ActionIcon>
                    </Tooltip>
                    {u.auth_source !== "oidc" && (
                      <Tooltip
                        label={
                          isSelf
                            ? "Use 'Change password' in the user menu"
                            : "Reset password"
                        }
                      >
                        <span>
                          <ActionIcon
                            variant="subtle"
                            aria-label={`Reset password for ${u.username}`}
                            disabled={isSelf}
                            onClick={() => setResetTarget(u)}
                          >
                            <KeyRound size={16} />
                          </ActionIcon>
                        </span>
                      </Tooltip>
                    )}
                    <Tooltip
                      label={isSelf ? "You can't delete yourself" : "Delete"}
                    >
                      <span>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Delete ${u.username}`}
                          disabled={isSelf}
                          onClick={() => setDeleteTarget(u)}
                        >
                          <Trash2 size={16} />
                        </ActionIcon>
                      </span>
                    </Tooltip>
                  </Group>
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>

      <UserDrawer
        opened={drawerMode !== null}
        // Keep the last open mode while the drawer slides out — flipping to
        // "create" via `?? "create"` would briefly render the password input
        // + requirements list during the ~250ms close animation, flashing
        // red between Administrator and Allowed roles.
        mode={drawerMode ?? lastDrawerMode.current ?? "create"}
        initialUser={editTarget}
        currentUsername={currentUsername}
        availableRoles={availableRoles}
        onClose={() => {
          setDrawerMode(null);
          setEditTarget(undefined);
        }}
        onSubmit={(p) =>
          p.mode === "create" ? onCreateSubmit(p) : onEditSubmit(p)
        }
        loading={createUser.isPending || updateUser.isPending}
      />

      <ResetPasswordModal
        opened={resetTarget !== undefined}
        username={resetTarget?.username}
        onClose={() => setResetTarget(undefined)}
        onSubmit={onResetSubmit}
        loading={resetPwd.isPending}
      />

      <ConfirmDeleteModal
        opened={deleteTarget !== undefined}
        onClose={() => setDeleteTarget(undefined)}
        onConfirm={onConfirmDelete}
        items={deleteTarget ? [deleteTarget.username] : []}
        extraWarning={
          deleteTarget?.auth_source === "oidc"
            ? "They will be re-created on their next SSO sign-in unless the IdP denies them. Disable the user to block access."
            : undefined
        }
        loading={deleteUser.isPending}
      />
    </Stack>
  );
}
