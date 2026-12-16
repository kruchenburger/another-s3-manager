import { Alert, Badge, Button, Group, Loader, Stack, Text } from "@mantine/core";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  invalidateAfterSsoLinkAction,
  useCreateSsoLink,
  useDeleteSsoLink,
  useSsoLinkPreview,
} from "@/features/admin/hooks/useAdminSsoLink";
import {
  isStaleSsoLinkError,
  ssoLinkErrorMessage,
} from "@/features/admin/api/ssoLinkErrors";
import { SSO_LINK_STATE_META } from "@/components/Admin/ssoLinkMeta";
import { SsoLinkModal } from "@/components/Admin/SsoLinkModal";
import {
  SsoLinkConfirmModal,
  type SsoLinkConfirmValues,
  type SsoLinkIntent,
} from "@/components/Admin/SsoLinkConfirmModal";
import { runWithToasts } from "@/utils/mutationToast";
import { clearCsrfToken } from "@/utils/csrf";
import { formatLocaleDateTime } from "@/utils/formatDate";
import { getErrorMessage } from "@/utils/apiError";
import type { AdminUser, SsoLink } from "@/types/api";

function Field({ label, value }: { label: string; value: string }) {
  return (
    <Text size="sm">
      <Text span c="dimmed">
        {label}:
      </Text>{" "}
      {value}
    </Text>
  );
}

function LinkFields({ link }: { link: SsoLink }) {
  return (
    <>
      {link.email !== undefined && <Field label="Email" value={link.email} />}
      {link.expires_at !== undefined && (
        <Field label="Expires" value={formatLocaleDateTime(link.expires_at)} />
      )}
      {link.issuer_host !== undefined && (
        <Field label="Identity provider" value={link.issuer_host} />
      )}
      {link.subject !== undefined && (
        <Field label="Subject" value={link.subject} />
      )}
      {link.last_login_at !== undefined && (
        <Field
          label="Last SSO sign-in"
          value={link.last_login_at ? formatLocaleDateTime(link.last_login_at) : "never"}
        />
      )}
    </>
  );
}

interface SsoLinkSectionProps {
  user: AdminUser & { sso_link: SsoLink };
  currentUsername: string;
}

/**
 * The drawer's "Sign-in" section: the account's SSO link state and the
 * actions the server allows for it (preview `actions`).
 */
export function SsoLinkSection({ user, currentUsername }: SsoLinkSectionProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const previewQuery = useSsoLinkPreview(user.id);
  const preview = previewQuery.data;
  const createLink = useCreateSsoLink();
  const deleteLink = useDeleteSsoLink();
  const [linkOpened, setLinkOpened] = useState(false);
  // The intent outlives `confirmOpened` so the dialog keeps its text while
  // it animates out.
  const [intent, setIntent] = useState<SsoLinkIntent | null>(null);
  const [confirmOpened, setConfirmOpened] = useState(false);
  const openConfirm = (next: SsoLinkIntent) => {
    setIntent(next);
    setConfirmOpened(true);
  };

  // The preview is the fresher source; fall back to the list row meanwhile.
  const link = preview?.sso_link ?? user.sso_link;
  const meta = SSO_LINK_STATE_META[link.state];
  const actions = preview?.actions ?? [];
  // Creating a link needs SSO; cancel, remove and unlink stay available for
  // existing rows even when SSO is no longer configured.
  const canLink =
    preview?.sso_configured === true &&
    (actions.includes("merge") || actions.includes("pending"));

  const signOut = async () => {
    // Same path as a password change: the session epoch moved on, so the
    // cached session is useless and must not be refetched.
    await qc.cancelQueries();
    clearCsrfToken();
    qc.clear();
    navigate("/login", { replace: true });
  };

  const onConfirm = (values: SsoLinkConfirmValues) => {
    if (!intent || !preview || !confirmOpened) return;
    const l = preview.username;
    const selfAction =
      (intent.kind === "merge" || intent.kind === "unlink") &&
      l === currentUsername;
    const onSuccess = () => {
      setConfirmOpened(false);
      if (selfAction) void signOut();
    };
    const options = {
      errorMessage: ssoLinkErrorMessage,
      onError: (e: unknown) => {
        if (isStaleSsoLinkError(e)) {
          // The confirm token is stale: drop the dialog and reload the details.
          setConfirmOpened(false);
          void invalidateAfterSsoLinkAction(qc);
        }
      },
    };
    if (intent.kind === "merge") {
      runWithToasts(
        createLink,
        {
          userId: preview.user_id,
          payload: {
            mode: "merge",
            source_id: intent.candidate.id,
            confirm: intent.candidate.confirm,
            ...(values.confirmUsername !== undefined
              ? { confirm_username: values.confirmUsername }
              : {}),
          },
        },
        `${intent.candidate.username} merged into ${l}`,
        onSuccess,
        options,
      );
      return;
    }
    if (intent.kind === "pending") {
      runWithToasts(
        createLink,
        {
          userId: preview.user_id,
          payload: {
            mode: "pending",
            email: intent.email,
            days: intent.days,
            confirm: preview.confirm.pending ?? "",
          },
        },
        `${l} will be linked at the first SSO sign-in`,
        onSuccess,
        options,
      );
      return;
    }
    const successText = {
      cancel: `Pending SSO link of ${l} cancelled`,
      remove: `SSO link of ${l} removed`,
      unlink: `${l} unlinked from SSO`,
    }[intent.kind];
    runWithToasts(
      deleteLink,
      {
        userId: preview.user_id,
        payload: {
          confirm: preview.confirm[intent.kind] ?? "",
          ...(intent.kind === "unlink" ? { password: values.password } : {}),
        },
      },
      successText,
      onSuccess,
      options,
    );
  };

  return (
    <Stack gap={6}>
      <Text fw={600} size="sm">
        Sign-in
      </Text>
      <Group gap={6}>
        <Badge variant="light" color={meta.color}>
          {meta.label}
        </Badge>
      </Group>
      <LinkFields link={link} />
      {user.sso_waiting_first_login && (
        <Text size="sm" c="yellow">
          Waiting for the first SSO sign-in to apply access
        </Text>
      )}
      {previewQuery.isLoading && <Loader size="xs" />}
      {previewQuery.isError && (
        <Alert color="red" variant="light">
          Couldn&apos;t load SSO link details:{" "}
          {getErrorMessage(previewQuery.error)}
        </Alert>
      )}
      {preview && (
        <Group gap="xs">
          {canLink && (
            <Button size="xs" variant="light" onClick={() => setLinkOpened(true)}>
              Link SSO identity
            </Button>
          )}
          {actions.includes("cancel") && (
            <Button
              size="xs"
              variant="light"
              color="red"
              onClick={() => openConfirm({ kind: "cancel" })}
            >
              Cancel pending link
            </Button>
          )}
          {actions.includes("unlink") && (
            <Button
              size="xs"
              variant="light"
              color="red"
              onClick={() => openConfirm({ kind: "unlink" })}
            >
              Unlink SSO
            </Button>
          )}
          {actions.includes("remove") && (
            <Button
              size="xs"
              variant="light"
              color="red"
              onClick={() => openConfirm({ kind: "remove" })}
            >
              Remove SSO link
            </Button>
          )}
        </Group>
      )}

      {preview && canLink && (
        <SsoLinkModal
          opened={linkOpened}
          preview={preview}
          onClose={() => setLinkOpened(false)}
          onContinue={(next) => {
            setLinkOpened(false);
            openConfirm(next);
          }}
        />
      )}
      <SsoLinkConfirmModal
        opened={confirmOpened}
        intent={intent}
        preview={preview}
        currentUsername={currentUsername}
        onClose={() => {
          // Back from a merge or pending confirmation returns to the picker.
          if (intent?.kind === "merge" || intent?.kind === "pending") {
            setLinkOpened(true);
          }
          setConfirmOpened(false);
        }}
        onConfirm={onConfirm}
        loading={createLink.isPending || deleteLink.isPending}
      />
    </Stack>
  );
}
