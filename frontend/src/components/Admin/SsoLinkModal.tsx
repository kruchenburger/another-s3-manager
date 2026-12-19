import {
  Alert,
  Badge,
  Button,
  Group,
  Loader,
  Modal,
  NumberInput,
  Radio,
  ScrollArea,
  SegmentedControl,
  Stack,
  Tabs,
  Text,
  TextInput,
} from "@mantine/core";
import { useMemo, useState } from "react";
import { useSsoLinkCandidates } from "@/features/admin/hooks/useAdminSsoLink";
import { pluralTokens } from "@/components/Admin/ssoLinkMeta";
import {
  PENDING_TOKENS_SENTENCE,
  type SsoLinkIntent,
} from "@/components/Admin/SsoLinkConfirmModal";
import { formatLocaleDateTime } from "@/utils/formatDate";
import { getErrorMessage } from "@/utils/apiError";
import type { SsoLinkCandidate, SsoLinkPreview } from "@/types/api";

export const DAY_PRESETS = ["1", "7", "14", "30"] as const;
export const MIN_LINK_DAYS = 1;
export const MAX_LINK_DAYS = 180;

const PENDING_UNAVAILABLE_TEXT: Record<
  NonNullable<SsoLinkPreview["pending_unavailable_reason"]>,
  string
> = {
  EMAIL_LINKING_OFF:
    "The operator has to turn on auth.oidc.email_linking first (see docs)",
  ADMIN_NEEDS_MERGE: "Administrators can only be linked by merging",
  SSO_NOT_CONFIGURED: "SSO is not configured on this instance",
};

/** A whole number of days within 1–180, or null. */
export function parseLinkDays(value: string | number): number | null {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isInteger(n) || n < MIN_LINK_DAYS || n > MAX_LINK_DAYS) {
    return null;
  }
  return n;
}

const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+$/;

interface SsoLinkModalProps {
  opened: boolean;
  preview: SsoLinkPreview;
  onClose: () => void;
  onContinue: (intent: SsoLinkIntent) => void;
}

function CandidateDetails({ c }: { c: SsoLinkCandidate }) {
  return (
    // Rendered inside Radio's <p> description: spans only, no block elements.
    <Stack component="span" gap={0}>
      <Text component="span" display="block" size="xs" c="dimmed">
        Subject: {c.subject}
      </Text>
      <Text component="span" display="block" size="xs" c="dimmed">
        Email: {c.email ?? "not stored"}
      </Text>
      <Text component="span" display="block" size="xs" c="dimmed">
        Last SSO sign-in: {formatLocaleDateTime(c.last_login_at)} · Created:{" "}
        {formatLocaleDateTime(c.created_at)}
      </Text>
      <Text component="span" display="block" size="xs" c="dimmed">
        Roles: {c.roles.length > 0 ? c.roles.join(", ") : "none"} ·{" "}
        {pluralTokens(c.active_pats)}
      </Text>
      {c.is_disabled && (
        <Text component="span" display="block" size="xs" c="yellow">
          Enable this account to merge it
        </Text>
      )}
    </Stack>
  );
}

/**
 * "Link SSO identity": pick an existing SSO account to merge (L1) or wait for
 * the first SSO sign-in with a verified email (L2). Continue hands the choice
 * to SsoLinkConfirmModal; nothing is written here.
 */
export function SsoLinkModal({
  opened,
  preview,
  onClose,
  onContinue,
}: SsoLinkModalProps) {
  const canMerge = preview.actions.includes("merge");
  const canPending = preview.actions.includes("pending");
  const [tab, setTab] = useState<string>(canMerge ? "merge" : "pending");
  const [filter, setFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [preset, setPreset] = useState<string>("7");
  const [customDays, setCustomDays] = useState<string | number>("");

  const candidatesQuery = useSsoLinkCandidates(
    preview.user_id,
    opened && canMerge && tab === "merge",
  );
  const candidates = useMemo(
    () => candidatesQuery.data?.candidates ?? [],
    [candidatesQuery.data],
  );
  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return needle
      ? candidates.filter((c) => c.username.toLowerCase().includes(needle))
      : candidates;
  }, [candidates, filter]);
  const selected = candidates.find(
    (c) => String(c.id) === selectedId && !c.is_disabled,
  );

  const days =
    preset === "custom" ? parseLinkDays(customDays) : parseLinkDays(preset);
  const emailOk = EMAIL_SHAPE.test(email.trim());
  const customInvalid =
    preset === "custom" && customDays !== "" && days === null;

  const onSubmit = () => {
    if (tab === "merge") {
      if (!selected || !candidatesQuery.data) return;
      onContinue({
        kind: "merge",
        candidate: selected,
        mode: candidatesQuery.data.mode,
      });
    } else {
      if (!emailOk || days === null) return;
      onContinue({ kind: "pending", email: email.trim(), days });
    }
  };

  const continueDisabled =
    tab === "merge" ? !selected : !canPending || !emailOk || days === null;

  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={`Link SSO identity to ${preview.username}`}
      size="lg"
      centered
    >
      <Stack gap="md">
        <Tabs value={tab} onChange={(v) => v && setTab(v)}>
          <Tabs.List>
            <Tabs.Tab value="merge" disabled={!canMerge}>
              Existing SSO account
            </Tabs.Tab>
            <Tabs.Tab value="pending" disabled={!canPending}>
              Wait for first SSO sign-in
            </Tabs.Tab>
          </Tabs.List>
          {!canPending && preview.pending_unavailable_reason && (
            <Text size="xs" c="dimmed" mt={6}>
              Wait for first SSO sign-in:{" "}
              {PENDING_UNAVAILABLE_TEXT[preview.pending_unavailable_reason]}
            </Text>
          )}

          <Tabs.Panel value="merge" pt="md">
            <Stack gap="sm">
              <Alert color="yellow" variant="light">
                Check the SSO account&apos;s subject in your identity provider
                before merging. A username alone does not prove who owns it.
              </Alert>
              <TextInput
                label="Filter by username"
                value={filter}
                onChange={(e) => setFilter(e.currentTarget.value)}
              />
              {candidatesQuery.isLoading && <Loader size="sm" />}
              {candidatesQuery.isError && (
                <Text size="sm" c="red">
                  Couldn&apos;t load SSO accounts:{" "}
                  {getErrorMessage(candidatesQuery.error)}
                </Text>
              )}
              {candidatesQuery.data?.truncated && (
                <Text size="xs" c="dimmed">
                  The list shows the 500 most recent SSO accounts; older ones
                  are not listed.
                </Text>
              )}
              {candidatesQuery.isSuccess && candidates.length === 0 && (
                <Text size="sm" c="dimmed">
                  No SSO accounts to merge.
                </Text>
              )}
              {candidatesQuery.isSuccess &&
                candidates.length > 0 &&
                visible.length === 0 && (
                  <Text size="sm" c="dimmed">
                    No SSO account matches this filter.
                  </Text>
                )}
              <ScrollArea.Autosize mah={320}>
                <Radio.Group
                  value={selectedId}
                  onChange={setSelectedId}
                  aria-label="SSO account to merge"
                >
                  <Stack gap="sm">
                    {visible.map((c) => (
                      <Radio
                        key={c.id}
                        value={String(c.id)}
                        disabled={c.is_disabled}
                        label={
                          <Group gap={6}>
                            <Text size="sm" fw={600}>
                              {c.username}
                            </Text>
                            {c.is_admin && (
                              <Badge size="xs" color="mutedSlateBlue">
                                admin
                              </Badge>
                            )}
                            {c.is_disabled && (
                              <Badge size="xs" color="red">
                                Disabled
                              </Badge>
                            )}
                          </Group>
                        }
                        description={<CandidateDetails c={c} />}
                      />
                    ))}
                  </Stack>
                </Radio.Group>
              </ScrollArea.Autosize>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="pending" pt="md">
            <Stack gap="sm">
              <TextInput
                label="Verified email at the identity provider"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.currentTarget.value)}
                autoComplete="off"
              />
              <Stack gap={4}>
                <Text size="sm" fw={500}>
                  Link expires after
                </Text>
                <SegmentedControl
                  value={preset}
                  onChange={setPreset}
                  data={[
                    ...DAY_PRESETS.map((d) => ({
                      value: d,
                      label: `${d} day${d === "1" ? "" : "s"}`,
                    })),
                    { value: "custom", label: "Custom" },
                  ]}
                />
                {preset === "custom" && (
                  <NumberInput
                    label="Days"
                    min={MIN_LINK_DAYS}
                    max={MAX_LINK_DAYS}
                    allowDecimal={false}
                    allowNegative={false}
                    value={customDays}
                    onChange={setCustomDays}
                    error={
                      customInvalid
                        ? "Choose a whole number of days from 1 to 180."
                        : undefined
                    }
                  />
                )}
              </Stack>
              <Text size="xs" c="dimmed">
                If this person has already signed in with SSO, cancel this and
                use Existing SSO account instead.
              </Text>
              <Text size="xs" c="dimmed">
                {PENDING_TOKENS_SENTENCE}
              </Text>
            </Stack>
          </Tabs.Panel>
        </Tabs>

        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={onSubmit} disabled={continueDisabled}>
            Continue
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
