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

/** The server answers, but has no usable configuration. */
const isOutage = (error: unknown): boolean =>
  getErrorCode(error)?.startsWith("CONFIG_") === true;

/**
 * The configuration an admin page edits, and the only way the page saves it.
 *
 * While `editing` is true the page keeps the document its draft started from, so a
 * background refetch never puts a newer version on old unsaved values. A save names
 * that version; when somebody else saved first the draft stays and every further save
 * is blocked until the page moves to the current document. A managed file has no
 * `generation`: nobody saves over it, so the page always shows the current content.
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
  // With versions and a loaded document only the server saying "unavailable" closes the
  // page: after a lost connection the version still protects the next save.
  const error =
    config?.generation != null && !isOutage(query.error) ? null : query.error;

  const submit = (
    next: AppConfig,
    successMessage: string,
    onSuccess?: () => void,
    onConflict?: () => void,
  ): void => {
    if (error) return;
    if (stale) {
      setDialog("conflict");
      return;
    }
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
    error,
    /** A draft is open: an error hides or locks its form, but must not drop it. */
    draftKept: pinned,
    retry: () => void query.refetch(),
    retrying: query.isFetching,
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
