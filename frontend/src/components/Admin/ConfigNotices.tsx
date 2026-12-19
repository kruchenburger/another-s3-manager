import type { Ref } from "react";
import { Alert, Button, Stack, Text } from "@mantine/core";
import { EmptyState } from "@/components/EmptyState/EmptyState";
import {
  isManaged,
  keyIsUnusable,
  MANAGED_HINT,
} from "@/features/admin/configState";
import { getErrorCode, getErrorMessage } from "@/utils/apiError";
import type { AppConfig } from "@/types/api";

/** Where the settings live and what the operator has to look at. */
export function ConfigNotices({ config }: { config: AppConfig }) {
  const state = config.configuration;
  if (!state) return null;
  return (
    <>
      {isManaged(config) ? (
        <Alert color="yellow">{MANAGED_HINT}</Alert>
      ) : (
        <Text size="sm" c="dimmed">
          Settings are stored in the database.
        </Text>
      )}
      {keyIsUnusable(config) && (
        <Alert color="red">
          Stored storage credentials can't be read: the configuration key is
          missing or doesn't match. Ask the operator to restore or recover it.
        </Alert>
      )}
      {state.warnings.includes("ENDPOINT_COMPATIBILITY") && (
        <Alert color="yellow">
          Private storage access was preserved during upgrade. Ask the operator
          to review allowed storage origins.
        </Alert>
      )}
      {state.warnings.includes("SOURCE_IGNORED") && (
        <Alert color="yellow">
          A configuration file is present but is not being followed. Use asm
          config apply to import changes.
        </Alert>
      )}
      {state.warnings.includes("PLAINTEXT_BACKUP") && (
        <Alert color="yellow">
          The imported configuration backup contains plaintext credentials.
          Secure or remove it after verifying the upgrade.
        </Alert>
      )}
    </>
  );
}

export function ConfigLoading() {
  return (
    <Text c="dimmed" role="status">
      Loading configuration…
    </Text>
  );
}

/** The same inside an open drawer, whose draft stays until the configuration is back. */
export function ConfigErrorAlert({
  error,
  onRetry,
  retrying,
}: {
  error: unknown;
  onRetry: () => void;
  retrying: boolean;
}) {
  return (
    <Alert color="red" title="Couldn't load the configuration">
      <Stack gap="xs" align="flex-start">
        <Text size="sm">{getErrorMessage(error)}</Text>
        <Button
          size="xs"
          variant="default"
          onClick={onRetry}
          loading={retrying}
        >
          Retry
        </Button>
      </Stack>
    </Alert>
  );
}

/** A configuration that can't be loaded: the server's reason, never a stale form. */
export function ConfigErrorState({
  title,
  error,
  onRetry,
  retryRef,
}: {
  title: string;
  error: unknown;
  onRetry: () => void;
  retryRef?: Ref<HTMLButtonElement>;
}) {
  return (
    <EmptyState
      tone="warning"
      title={title}
      description={getErrorMessage(error)}
      cta={
        getErrorCode(error)?.startsWith("CONFIG_") ? (
          <Button ref={retryRef} onClick={onRetry}>
            Retry
          </Button>
        ) : undefined
      }
    />
  );
}
