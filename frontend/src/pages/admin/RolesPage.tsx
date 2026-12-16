import {
  ActionIcon,
  Anchor,
  Badge,
  Button,
  Group,
  Popover,
  Stack,
  Table,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { AlertTriangle, Plus, Pencil, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useMatch, useNavigate } from "react-router-dom";
import {
  useAdminConfig,
  useSaveConfig,
} from "@/features/admin/hooks/useAdminConfig";
import { toWritableConfig } from "@/features/admin/api/configShape";
import {
  roleAllowsDelete,
  stripIrrelevantFields,
} from "@/features/admin/api/roleShape";
import { ConfirmDeleteModal } from "@/components/Confirm/ConfirmDeleteModal";
import { EmptyState } from "@/components/EmptyState/EmptyState";
import { RoleDrawer } from "@/components/Admin/RoleDrawer";
import { runWithToasts } from "@/utils/mutationToast";
import { getErrorMessage } from "@/utils/apiError";
import type { AppConfig, AppRole } from "@/types/api";
import { roleTypeMeta } from "@/components/Admin/roleTypeMeta";
import classes from "@/components/rowActions.module.css";
import { docsPage } from "@/constants/links";

const ENV_ROLE_HINT =
  "Set by environment variables. Change them and restart to edit this role.";

/** Why a row's Edit/Delete is disabled, or null when it isn't. */
function lockedReason(role: AppRole, readOnly: boolean): string | null {
  if (role.managed_by_env) return ENV_ROLE_HINT;
  return readOnly ? "Roles are read-only (managed via ConfigMap)" : null;
}

export function RolesPage() {
  const { data: config, isLoading, error } = useAdminConfig();
  const save = useSaveConfig();
  const navigate = useNavigate();
  const [deleteTarget, setDeleteTarget] = useState<AppRole | undefined>();

  // URL → drawer mode. /admin/roles/new opens the create drawer; any other
  // /admin/roles/:roleName opens the edit drawer pre-filled. Both URL patterns
  // ALSO match the dynamic `:roleName` route (because :roleName captures the
  // literal string "new"), so disambiguate by preferring the more specific
  // /new match.
  const newMatch = useMatch("/admin/roles/new");
  const editMatch = useMatch("/admin/roles/:roleName");
  const isNewRoute = newMatch !== null;
  const editRoleName =
    !isNewRoute && editMatch
      ? decodeURIComponent(editMatch.params.roleName ?? "")
      : null;

  const drawerMode: "create" | "edit" | null = isNewRoute
    ? "create"
    : editRoleName
      ? "edit"
      : null;

  // Keep the last opened mode around so the drawer keeps its layout during the
  // close-animation (Mantine Drawer animates out over ~250ms — a sudden mode
  // flip mid-animation flashes the wrong content).
  const lastDrawerMode = useRef<"create" | "edit" | null>(null);
  useEffect(() => {
    if (drawerMode !== null) lastDrawerMode.current = drawerMode;
  }, [drawerMode]);
  const renderMode = drawerMode ?? lastDrawerMode.current ?? "create";

  // Memoize so the reference is stable across parent renders triggered by
  // unrelated state (mutation pending toggle, filter changes, etc.). Without
  // this, RoleDrawer's populate-effect (deps include initialRole) re-runs on
  // every parent render, overwriting the user's in-flight edits with the
  // pristine role from the config snapshot.
  const editRole = useMemo<AppRole | undefined>(
    () =>
      editRoleName && config
        ? config.roles.find((r) => r.name === editRoleName)
        : undefined,
    [editRoleName, config],
  );

  // Not-found redirect: if the URL points at a role that doesn't exist in the
  // loaded config, bounce back to the list and notify. We can only do this
  // once `config` is loaded — otherwise we'd false-trigger during the load.
  // Same bounce for a role set by environment variables: it can't be edited here.
  const editIsEnvRole = editRole?.managed_by_env === true;
  useEffect(() => {
    if (editRoleName && config && !editRole) {
      notifications.show({
        message: `Role "${editRoleName}" not found`,
        color: "red",
      });
      navigate("/admin/roles", { replace: true });
    } else if (editRoleName && editIsEnvRole) {
      notifications.show({ message: ENV_ROLE_HINT });
      navigate("/admin/roles", { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editRoleName, config]);

  const onSubmitRole = (
    role: AppRole,
    opts: { mode: "create" | "edit"; previousName?: string },
  ): void => {
    if (!config) return;

    // Role lists start from the writable roles, so roles set by environment
    // variables never travel in a save payload.
    const writable = toWritableConfig(config);
    if (opts.mode === "create") {
      const next: AppConfig = {
        ...writable,
        roles: [...writable.roles, role],
      };
      runWithToasts(save, next, `Role ${role.name} created`, () =>
        navigate("/admin/roles"),
      );
      return;
    }

    // Edit mode: drawer emits whatever the user typed, including empty
    // secret_access_key. Preserve the existing secret if the user didn't
    // enter a new one. Mirrors the previous RoleEditPage behaviour.
    const existing = config.roles.find((r) => r.name === opts.previousName);
    if (!existing) return;
    const merged: AppRole = {
      ...role,
      secret_access_key:
        role.secret_access_key && role.secret_access_key.trim() !== ""
          ? role.secret_access_key
          : existing.secret_access_key,
    };
    const cleaned = stripIrrelevantFields(merged);
    const next: AppConfig = {
      ...writable,
      roles: writable.roles.map((r) =>
        r.name === opts.previousName ? cleaned : r,
      ),
    };
    runWithToasts(save, next, `Role ${role.name} saved`, () =>
      navigate("/admin/roles"),
    );
  };

  if (isLoading) return null;

  if (error) {
    return (
      <EmptyState
        tone="warning"
        title="Couldn't load roles"
        description={getErrorMessage(error)}
      />
    );
  }

  if (!config) return null;

  const readOnly = config.is_read_only === true;

  const onConfirmDelete = (): void => {
    if (!deleteTarget) return;
    const targetName = deleteTarget.name;
    const writable = toWritableConfig(config);
    const next: AppConfig = {
      ...writable,
      roles: writable.roles.filter((r) => r.name !== targetName),
    };
    runWithToasts(save, next, `Role ${targetName} deleted`, () =>
      setDeleteTarget(undefined),
    );
  };

  // Visual: project primary for credentials-bearing types (signal "this role
  // needs secrets care"), neutral grey for everything else. Was hardcoded
  // "amber" which read as the old brand colour even after Phase 6b's flip.
  const typeColor = (t: AppRole["type"]): string =>
    t === "credentials" || t === "s3_compatible" ? "mutedSlateBlue" : "gray";

  return (
    <Stack gap="md">
      {config.roles.length === 0 ? (
        <EmptyState
          title="No roles defined"
          description="Click 'Add role' to create your first role."
          cta={
            !readOnly ? (
              <Button
                leftSection={<Plus size={16} />}
                onClick={() => navigate("/admin/roles/new")}
              >
                Add role
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          <Group justify="space-between" align="center">
            <Title order={2}>Roles</Title>
            <Button
              leftSection={<Plus size={16} />}
              disabled={readOnly}
              onClick={() => navigate("/admin/roles/new")}
            >
              Add role
            </Button>
          </Group>

          <Table highlightOnHover striped="even">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th w={140}>Type</Table.Th>
                <Table.Th w={140}>Buckets</Table.Th>
                <Table.Th>Description</Table.Th>
                <Table.Th w={140}>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {config.roles.map((r) => (
                <Table.Tr key={r.name} className={classes.row}>
                  <Table.Td>
                    {r.name}
                    {!roleAllowsDelete(r) && (
                      <Badge ml="xs" variant="light" color="gray">
                        no delete
                      </Badge>
                    )}
                    {r.sse_type && (
                      <Badge ml="xs" variant="light" color="gray">
                        {r.sse_type}
                      </Badge>
                    )}
                    {r.sse_key_from_env && (
                      <Badge ml="xs" variant="light" color="gray">
                        key from environment
                      </Badge>
                    )}
                    {r.sse_type === "SSE-C" &&
                      !r.sse_key_from_env &&
                      !r.managed_by_env && (
                        <Badge ml="xs" variant="light" color="yellow">
                          key not set
                        </Badge>
                      )}
                    {r.managed_by_env && (
                      // Click-to-open like FieldLabelWithHelp: a Tooltip can't hold a link.
                      <Popover width={280} position="top" withArrow shadow="md">
                        <Popover.Target>
                          <Badge
                            ml="xs"
                            variant="light"
                            color="gray"
                            component="button"
                            type="button"
                          >
                            From environment
                          </Badge>
                        </Popover.Target>
                        <Popover.Dropdown>
                          <Stack gap={4}>
                            <Text size="xs" c="dimmed">
                              {ENV_ROLE_HINT}
                            </Text>
                            <Anchor
                              href={docsPage("migrating-from-s3manager")}
                              target="_blank"
                              rel="noopener noreferrer"
                              size="xs"
                            >
                              How it works
                            </Anchor>
                          </Stack>
                        </Popover.Dropdown>
                      </Popover>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {(() => {
                      const meta = roleTypeMeta(r.type);
                      const TypeIcon = meta.icon;
                      return (
                        <Tooltip label={meta.description}>
                          <Badge
                            color={typeColor(r.type)}
                            variant="light"
                            leftSection={<TypeIcon size={12} />}
                          >
                            {meta.badgeLabel}
                          </Badge>
                        </Tooltip>
                      );
                    })()}
                  </Table.Td>
                  <Table.Td>
                    {(r.allowed_buckets?.length ?? 0) === 0 ? (
                      <Tooltip
                        multiline
                        w={280}
                        label="No bucket restriction set — this role lists every bucket its credentials can access (requires the s3:ListAllMyBuckets permission). Add buckets to limit it to specific ones."
                      >
                        <Badge
                          color="orange"
                          variant="filled"
                          leftSection={<AlertTriangle size={12} />}
                        >
                          All buckets
                        </Badge>
                      </Tooltip>
                    ) : (
                      <Text size="sm" c="dimmed">
                        {r.allowed_buckets!.length} buckets
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" lineClamp={1}>
                      {r.description ?? ""}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4} className={classes.actions}>
                      <Tooltip label={lockedReason(r, readOnly) ?? "Edit"}>
                        {/* <span> so the Tooltip still fires while the ActionIcon
                            is disabled (read-only) — disabled controls drop
                            pointer events; mirrors the UsersPage pattern. */}
                        <span>
                          <ActionIcon
                            variant="subtle"
                            aria-label={`Edit ${r.name}`}
                            disabled={lockedReason(r, readOnly) !== null}
                            onClick={() =>
                              navigate(
                                `/admin/roles/${encodeURIComponent(r.name)}`,
                              )
                            }
                          >
                            <Pencil size={16} />
                          </ActionIcon>
                        </span>
                      </Tooltip>
                      <Tooltip label={lockedReason(r, readOnly) ?? "Delete"}>
                        <span>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            aria-label={`Delete ${r.name}`}
                            disabled={lockedReason(r, readOnly) !== null}
                            onClick={() => setDeleteTarget(r)}
                          >
                            <Trash2 size={16} />
                          </ActionIcon>
                        </span>
                      </Tooltip>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </>
      )}

      <ConfirmDeleteModal
        opened={deleteTarget !== undefined}
        onClose={() => setDeleteTarget(undefined)}
        onConfirm={onConfirmDelete}
        items={deleteTarget ? [deleteTarget.name] : []}
        loading={save.isPending}
      />

      <RoleDrawer
        opened={drawerMode !== null && !editIsEnvRole}
        mode={renderMode}
        initialRole={editRole}
        config={config}
        readOnly={readOnly}
        onClose={() => navigate("/admin/roles")}
        onSubmit={onSubmitRole}
        loading={save.isPending}
      />
    </Stack>
  );
}
