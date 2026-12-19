import { useEffect } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Button, Group, Stack, Table, Text, Title } from "@mantine/core";
import { Database, Settings } from "lucide-react";
import { useBuckets } from "@/features/files/hooks/useBuckets";
import { useMe } from "@/features/auth/hooks/useMe";
import { EmptyState } from "@/components/EmptyState/EmptyState";
import { useConfig } from "@/hooks/useConfig";
import { QueryErrorState } from "@/components/QueryErrorState/QueryErrorState";
import { ApiError, getErrorCode, getErrorMessage } from "@/utils/apiError";

/** No buckets: an administrator may have chosen exactly that (schema_version 2 only). */
function NoBuckets({ roleId }: { roleId: string }) {
  const { data: config, isLoading } = useConfig();
  if (isLoading) return null;
  const role = config?.roles.find((r) => r.name === roleId);
  const denied =
    config?.schema_version === 2 && role?.allowed_buckets?.length === 0;
  return (
    <EmptyState
      title="No buckets accessible"
      description={
        denied
          ? "This role has no bucket access. Ask an administrator to change its bucket access."
          : `Role "${roleId}" has no buckets configured. Contact your admin.`
      }
    />
  );
}

export function RolePage() {
  const params = useParams<{ roleId: string }>();
  const roleId = decodeURIComponent(params.roleId ?? "");
  const navigate = useNavigate();
  const { data: buckets, isLoading, error } = useBuckets(roleId);
  const { data: me } = useMe();

  // Auto-open the bucket when the role has exactly one allowed bucket — saves
  // a click on the otherwise-degenerate "pick a bucket" list. `replace: true`
  // keeps Back returning to home instead of bouncing through this page.
  // Hook is declared before any early return to keep React's hook order stable.
  // The `!error` guard avoids redirecting into an unreachable bucket when the
  // hook returns stale cached buckets (length 1) while a fresh fetch is failing
  // with 403 — the user should see the 403 EmptyState instead of being silently
  // bounced past it.
  useEffect(() => {
    if (!error && buckets && buckets.length === 1) {
      navigate(
        `/r/${encodeURIComponent(roleId)}/b/${encodeURIComponent(buckets[0]!)}`,
        { replace: true },
      );
    }
  }, [buckets, roleId, navigate, error]);

  if (isLoading) return null;

  if (error instanceof ApiError && error.status === 403) {
    const isAdmin = me?.is_admin === true;
    const message = getErrorMessage(error);
    if (getErrorCode(error) === "ENDPOINT_NOT_ALLOWED") {
      return (
        <EmptyState
          tone="warning"
          title="Storage endpoint blocked"
          description={message}
        />
      );
    }

    // Legacy role and bucket denials still use plain text.
    const isRoleLevel =
      message.includes("don't have permission to use role") ||
      message.startsWith("Access denied:");

    if (isRoleLevel) {
      const adminRoleHint =
        "Edit this user's profile and add this role to their allowed roles.";
      const userRoleHint =
        "Ask your administrator to grant you access to this role.";
      return (
        <EmptyState
          tone="warning"
          title="Role not available"
          description={`${message} ${isAdmin ? adminRoleHint : userRoleHint}`}
          cta={
            isAdmin ? (
              <Button
                component={Link}
                to="/admin"
                leftSection={<Settings size={16} />}
                variant="filled"
              >
                Open admin to fix
              </Button>
            ) : undefined
          }
        />
      );
    }

    const adminBucketHint =
      "Edit this role and fill in 'Allowed Buckets' with the bucket names you want to access.";
    const userBucketHint =
      "Ask your administrator to configure 'Allowed Buckets' on this role.";
    return (
      <EmptyState
        tone="warning"
        title="Cannot list buckets for this role"
        description={`${message} ${isAdmin ? adminBucketHint : userBucketHint}`}
        cta={
          isAdmin ? (
            <Button
              component={Link}
              to="/admin"
              leftSection={<Settings size={16} />}
              variant="filled"
            >
              Open admin to fix
            </Button>
          ) : undefined
        }
      />
    );
  }

  // Non-403 errors (500, network failure, anything else) — surface the boundary
  // message instead of falling through to the empty-buckets EmptyState which
  // would mislead the user into thinking the role is misconfigured. The 403
  // case above keeps its bespoke admin/non-admin CTA copy.
  if (error) {
    return <QueryErrorState error={error} title="Couldn't load buckets" />;
  }

  if (!buckets || buckets.length === 0) {
    return <NoBuckets roleId={roleId} />;
  }

  // Single-bucket roles auto-redirect via the effect above; render nothing in
  // the same tick so the table doesn't flash before navigation. The `!error`
  // mirror of the effect guard prevents a blank screen when stale single-bucket
  // data coexists with a fresh non-403 error — without it the effect would
  // skip the redirect but this branch would still hide the EmptyState.
  if (!error && buckets.length === 1) return null;

  return (
    <Stack gap="md">
      <Title order={2}>{roleId}</Title>
      <Text c="dimmed">Pick a bucket to browse files.</Text>
      <Table highlightOnHover striped="even">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Bucket</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {buckets.map((bucket) => (
            <Table.Tr
              key={bucket}
              onClick={() =>
                navigate(
                  `/r/${encodeURIComponent(roleId)}/b/${encodeURIComponent(bucket)}`,
                )
              }
              style={{ cursor: "pointer" }}
              aria-label={`Open bucket ${bucket}`}
            >
              <Table.Td>
                <Group gap="sm" wrap="nowrap">
                  <Database
                    size={18}
                    color="var(--mantine-primary-color-filled)"
                  />
                  <Text>{bucket}</Text>
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  );
}
