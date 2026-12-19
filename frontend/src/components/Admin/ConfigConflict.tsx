import { Alert, Button, Group, Modal, Stack, Text } from "@mantine/core";
import type { ConfigEditor } from "@/features/admin/hooks/useConfigEditor";

const TITLE = "Configuration changed";
const BODY =
  "Someone changed the configuration after you opened this page. Your edits have not been saved.";
const RELOAD = "Reload and discard my edits";

/** Asks what to do with a refused draft. Closing it in any way keeps the draft. */
export function ConfigConflictDialog({ editor }: { editor: ConfigEditor }) {
  const discarding = editor.dialog === "discard";
  const close = () => editor.setDialog(null);
  return (
    <Modal
      opened={editor.dialog !== null}
      onClose={close}
      title={TITLE}
      centered
      // Above the role drawer, which has the default Mantine modal level.
      zIndex={300}
    >
      <Stack gap="md">
        <Text aria-live="polite">
          {discarding
            ? "Discard your unsaved changes and load the current configuration?"
            : BODY}
        </Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={close} disabled={editor.reloading}>
            {discarding ? "Cancel" : "Keep editing"}
          </Button>
          {discarding ? (
            <Button
              color="red"
              onClick={() => void editor.reload()}
              loading={editor.reloading}
            >
              Reload configuration
            </Button>
          ) : (
            <Button onClick={editor.requestReload} loading={editor.reloading}>
              {RELOAD}
            </Button>
          )}
        </Group>
      </Stack>
    </Modal>
  );
}

/** Stays beside a kept draft: says why it can't be saved and offers the way out. */
export function StaleDraftAlert({ editor }: { editor: ConfigEditor }) {
  if (!editor.stale) return null;
  return (
    <Alert color="yellow" title={TITLE}>
      <Stack gap="xs" align="flex-start">
        <Text size="sm">{BODY}</Text>
        <Button size="xs" variant="default" onClick={editor.requestReload}>
          {RELOAD}
        </Button>
      </Stack>
    </Alert>
  );
}
