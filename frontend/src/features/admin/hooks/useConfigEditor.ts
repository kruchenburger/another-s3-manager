import { useState } from "react";
import { notifications } from "@mantine/notifications";
import {
  useAdminConfig,
  useSaveConfig,
} from "@/features/admin/hooks/useAdminConfig";
import { getErrorCode, getErrorMessage } from "@/utils/apiError";
import { runWithToasts } from "@/utils/mutationToast";
import type { AppConfig } from "@/types/api";

export type ConflictDialog = "conflict" | "discard" | null;

const isConflict = (error: unknown): boolean =>
  getErrorCode(error) === "CONFIG_CONFLICT";

/**
 * The configuration an admin page edits, and the only way the page saves it.
 *
 * While `editing` is true the page keeps the document its draft started from, so a
 * background refetch never puts a newer version on old unsaved values. A save names
 * that version; when somebody else saved first the draft stays and every further save
 * is blocked until the page moves to the current document. A configuration without a
 * `generation` (config.json) has no versions and behaves as it always did.
 */
export function useConfigEditor(editing: boolean) {
  const query = useAdminConfig();
  const [held, setHeld] = useState<AppConfig | undefined>(query.data);
  const pinned = editing && held?.generation != null;
  const config = pinned ? held : query.data;
  if (config !== held) setHeld(config);

  const save = useSaveConfig(config?.generation);
  const [refused, setRefused] = useState<string | null>(null);
  const [dialog, setDialog] = useState<ConflictDialog>(null);
  const [reloading, setReloading] = useState(false);
  // Moves on every deliberate reload: the page drops its draft when it changes.
  const [revision, setRevision] = useState(0);
  const stale = refused !== null && config?.generation === refused;

  const submit = (
    next: AppConfig,
    successMessage: string,
    onSuccess?: () => void,
    onConflict?: () => void,
  ): void => {
    if (stale) return;
    runWithToasts(save, next, successMessage, onSuccess, {
      handled: isConflict,
      onError: (error) => {
        if (!isConflict(error)) return;
        setRefused(config?.generation ?? null);
        setDialog("conflict");
        // Ready for when the draft is gone; until then the page keeps its own document.
        void query.refetch();
        onConflict?.();
      },
    });
  };

  const reload = async (): Promise<void> => {
    setReloading(true);
    const fresh = await query.refetch();
    setReloading(false);
    if (fresh.error || !fresh.data) {
      notifications.show({
        color: "red",
        message: getErrorMessage(fresh.error),
      });
      return;
    }
    setHeld(fresh.data);
    setRefused(null);
    setDialog(null);
    setRevision((value) => value + 1);
  };

  return {
    config,
    isLoading: query.isLoading,
    // A failed background refetch must not take an open draft away.
    error: pinned ? null : query.error,
    retry: () => void query.refetch(),
    submit,
    saving: save.isPending,
    /** A page with versions locks its fields while a save is on its way. */
    locked: save.isPending && config?.generation != null,
    stale,
    dialog,
    setDialog,
    /** Without a draft there is nothing to confirm before reloading. */
    requestReload: () => (editing ? setDialog("discard") : void reload()),
    reload,
    reloading,
    revision,
  };
}

export type ConfigEditor = ReturnType<typeof useConfigEditor>;
