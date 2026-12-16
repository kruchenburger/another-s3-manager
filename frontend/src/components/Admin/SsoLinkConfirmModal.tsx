import {
  Alert,
  Button,
  Group,
  List,
  Modal,
  PasswordInput,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { AlertTriangle } from "lucide-react";
import { useEffect, useState } from "react";
import { usePasswordPolicy } from "@/features/auth/hooks/usePasswordPolicy";
import {
  PasswordRequirementsList,
  meetsPolicy,
} from "@/components/Auth/PasswordRequirementsList";
import { pluralTokens } from "@/components/Admin/ssoLinkMeta";
import { formatLocaleDateTime } from "@/utils/formatDate";
import type {
  SsoLinkCandidate,
  SsoLinkPreview,
  SsoMappingMode,
} from "@/types/api";

/** What the admin is about to confirm. */
export type SsoLinkIntent =
  | { kind: "merge"; candidate: SsoLinkCandidate; mode: SsoMappingMode }
  | { kind: "pending"; email: string; days: number }
  | { kind: "cancel" }
  | { kind: "remove" }
  | { kind: "unlink" };

export interface SsoLinkConfirmValues {
  confirmUsername?: string;
  password?: string;
}

export const PENDING_TOKENS_SENTENCE =
  "MCP tokens that exist when they first sign in with SSO are kept (or revoked if a password change is pending then); they act with whatever access the account has then.";

const TITLES: Record<SsoLinkIntent["kind"], string> = {
  merge: "Merge SSO account",
  pending: "Wait for first SSO sign-in",
  cancel: "Cancel pending link",
  remove: "Remove SSO link",
  unlink: "Unlink SSO",
};

const CONFIRM_LABELS: Record<SsoLinkIntent["kind"], string> = {
  merge: "Merge",
  pending: "Create pending link",
  cancel: "Cancel pending link",
  remove: "Remove SSO link",
  unlink: "Unlink SSO",
};

/** The consequences listed in the confirmation, in reading order. */
export function ssoLinkConsequences(
  intent: SsoLinkIntent,
  preview: SsoLinkPreview,
  now: Date = new Date(),
): string[] {
  const l = preview.username;
  const m = preview.active_pats;
  switch (intent.kind) {
    case "merge": {
      const x = intent.candidate;
      const lines = [
        `${x.username} will be deleted. Its ${pluralTokens(x.active_pats)} will be revoked.`,
        `${x.username}'s roles are not transferred: ${x.roles.length > 0 ? x.roles.join(", ") : "none"}.`,
      ];
      if (x.is_admin) {
        lines.push(`${x.username}'s administrator rights are not transferred.`);
      }
      lines.push(`${l} will sign in with SSO only. Its password is removed.`);
      lines.push(
        preview.must_change_password
          ? `${l}'s ${pluralTokens(m)} will be revoked because a password change was pending.`
          : `${l} keeps its ${pluralTokens(m)}.`,
      );
      // The mode is the instance's current one from the server, never inferred.
      if (intent.mode === "sync") {
        lines.push(
          `Access will come from the SSO role mapping at ${l}'s next sign-in. Until then ${l}'s tokens do not work.`,
        );
      }
      return lines;
    }
    case "pending": {
      const until = new Date(now.getTime() + intent.days * 86_400_000);
      const lines = [
        `${l} will be linked to the person who first signs in with SSO using the verified email ${intent.email}.`,
        `The link expires in ${intent.days} day${intent.days === 1 ? "" : "s"} (${formatLocaleDateTime(until.toISOString())}). ${l} keeps its password until then.`,
        PENDING_TOKENS_SENTENCE,
      ];
      if (preview.mode === "sync") {
        lines.push("Access will then come from the SSO role mapping.");
      }
      return lines;
    }
    case "cancel":
      return [
        `The pending SSO link of ${l} will be deleted. The account is unchanged.`,
      ];
    case "remove":
      return [
        `The SSO link of ${l} will be removed. Its password, MCP tokens and every other setting stay as they are.`,
        "A later SSO sign-in of this person creates a new account.",
      ];
    case "unlink": {
      const lines = [
        `${l} will sign in with a password. Set a temporary password below; it must be changed at the next sign-in.`,
        `${l}'s ${pluralTokens(m)} will be revoked.`,
      ];
      if (preview.is_disabled) {
        lines.push(
          `${l} is disabled and stays disabled. Enable it afterwards to let them sign in.`,
        );
      }
      lines.push(
        "The next SSO sign-in of this person creates a new account unless you link it again.",
      );
      return lines;
    }
  }
}

interface SsoLinkConfirmModalProps {
  opened: boolean;
  intent: SsoLinkIntent | null;
  preview: SsoLinkPreview | undefined;
  /** The signed-in admin: acting on their own account signs them out. */
  currentUsername: string;
  onClose: () => void;
  onConfirm: (values: SsoLinkConfirmValues) => void;
  loading?: boolean;
}

/**
 * The one confirmation for every SSO link action (merge, pending, cancel,
 * unlink, remove). Same Modal + Stack + right-aligned Cancel/confirm layout as
 * ConfirmDeleteModal and ResetPasswordModal.
 */
export function SsoLinkConfirmModal({
  opened,
  intent,
  preview,
  currentUsername,
  onClose,
  onConfirm,
  loading,
}: SsoLinkConfirmModalProps) {
  const [typedUsername, setTypedUsername] = useState("");
  const [password, setPassword] = useState("");
  const { data: policy, isError: policyFailed } = usePasswordPolicy();

  // Each opening starts with empty typed fields.
  useEffect(() => {
    if (opened) {
      setTypedUsername("");
      setPassword("");
    }
  }, [opened]);

  const kind = intent?.kind;
  const needsTypedName =
    intent?.kind === "merge" && preview?.is_admin === true;
  const typedMatches =
    intent?.kind === "merge" && typedUsername === intent.candidate.username;
  const unlinkBlocked =
    kind === "unlink" &&
    preview?.unlink_unavailable_reason === "LOCAL_LOGIN_UNAVAILABLE";
  const passwordOk = policy
    ? meetsPolicy(password, policy)
    : policyFailed && password.length > 0;
  const signsOut =
    (kind === "merge" || kind === "unlink") &&
    preview?.username === currentUsername;

  const confirmDisabled =
    !intent ||
    !preview ||
    (needsTypedName && !typedMatches) ||
    unlinkBlocked ||
    (kind === "unlink" && !passwordOk);

  const lines = intent && preview ? ssoLinkConsequences(intent, preview) : [];

  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={kind ? TITLES[kind] : ""}
      centered
    >
      <Stack gap="md">
        <List spacing={6} size="sm">
          {lines.map((line) => (
            <List.Item key={line}>{line}</List.Item>
          ))}
        </List>
        {signsOut && (
          <Text size="sm" c="yellow">
            This is your own account: you will be signed out.
          </Text>
        )}
        {unlinkBlocked && preview && (
          <Alert color="red" variant="light" icon={<AlertTriangle size={16} />}>
            Local sign-in is off for this account (LOCAL_LOGIN=
            {preview.local_login}); change it first or use console recovery
          </Alert>
        )}
        {kind === "unlink" && !unlinkBlocked && (
          <Stack gap={4}>
            <PasswordInput
              label="Temporary password"
              required
              value={password}
              onChange={(e) => setPassword(e.currentTarget.value)}
            />
            {policy && (
              <PasswordRequirementsList password={password} policy={policy} />
            )}
            {policyFailed && (
              <Alert
                color="yellow"
                variant="light"
                icon={<AlertTriangle size={16} />}
              >
                Couldn't load password policy — the server will validate the new
                password on save.
              </Alert>
            )}
          </Stack>
        )}
        {needsTypedName && intent?.kind === "merge" && (
          <TextInput
            label={`Type ${intent.candidate.username} to confirm`}
            description="A wrong pick hands this administrator's rights to someone else."
            value={typedUsername}
            onChange={(e) => setTypedUsername(e.currentTarget.value)}
            autoComplete="off"
          />
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose} disabled={loading}>
            {kind === "merge" || kind === "pending" ? "Back" : "Close"}
          </Button>
          <Button
            color={kind === "pending" ? undefined : "red"}
            onClick={() =>
              onConfirm({
                ...(needsTypedName ? { confirmUsername: typedUsername } : {}),
                ...(kind === "unlink" ? { password } : {}),
              })
            }
            disabled={confirmDisabled}
            loading={loading}
          >
            {kind ? CONFIRM_LABELS[kind] : "Confirm"}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
