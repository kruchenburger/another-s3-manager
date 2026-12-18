import type { ReactNode } from "react";
import { Button, Group, List, Modal, Stack, Text } from "@mantine/core";

interface ConfirmDeleteModalProps {
  opened: boolean;
  onClose: () => void;
  onConfirm: () => void;
  /** Names of items to delete. If 1, shown inline. If many, shown as list. */
  items: string[];
  loading?: boolean;
  extraWarning?: string;
  /** Overrides for a non-delete destructive action (e.g. disconnecting an app). */
  title?: string;
  confirmLabel?: string;
  /** Replaces the "Delete … ? This cannot be undone." sentence. */
  message?: ReactNode;
}

export function ConfirmDeleteModal({
  opened,
  onClose,
  onConfirm,
  items,
  loading,
  extraWarning,
  title = "Confirm deletion",
  confirmLabel = "Delete",
  message,
}: ConfirmDeleteModalProps) {
  const single = items.length === 1;

  return (
    <Modal opened={opened} onClose={onClose} title={title} centered>
      <Stack gap="md">
        {message ? (
          <Text>{message}</Text>
        ) : single ? (
          <Text>
            Delete <Text span fw={600}>{items[0]}</Text>? This cannot be undone.
          </Text>
        ) : (
          <>
            <Text>Delete the following {items.length} items? This cannot be undone.</Text>
            <List spacing={4} size="sm" withPadding>
              {items.slice(0, 10).map((name) => (
                <List.Item key={name}>{name}</List.Item>
              ))}
              {items.length > 10 && (
                <List.Item>
                  <Text c="dimmed">…and {items.length - 10} more</Text>
                </List.Item>
              )}
            </List>
          </>
        )}
        {extraWarning && <Text size="sm" c="yellow">{extraWarning}</Text>}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button color="red" onClick={onConfirm} loading={loading}>
            {confirmLabel}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
