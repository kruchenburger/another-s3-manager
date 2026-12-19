import {
  Alert,
  Button,
  Group,
  Paper,
  Stack,
  Tabs,
  Text,
  Title,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Download } from "lucide-react";
import { useEffect, useRef, useState, type FocusEvent } from "react";
import { useConfigEditor } from "@/features/admin/hooks/useConfigEditor";
import { exportConfig } from "@/features/admin/api/adminApi";
import { toWritableConfig } from "@/features/admin/api/configShape";
import {
  ConfigConflictDialog,
  StaleDraftAlert,
} from "@/components/Admin/ConfigConflict";
import {
  ConfigErrorState,
  ConfigLoading,
  ConfigNotices,
} from "@/components/Admin/ConfigNotices";
import type { AppConfig } from "@/types/api";
import { SettingsGeneralTab } from "./SettingsGeneralTab";
import { SettingsSecurityTab } from "./SettingsSecurityTab";
import { SettingsMcpTab } from "./SettingsMcpTab";

const MB = 1024 * 1024;

/** Shape of the Settings form values. Exported so each tab body can type its
 *  `form` prop precisely — keeps `getInputProps("foo")` type-safe across the
 *  split components. */
export interface SettingsFormValues {
  max_client_load: number;
  disable_deletion: boolean;
  enable_lazy_loading: boolean;
  max_file_size_mb: number;
  preview_text_extensions: string[];
  upload_inline_extensions: string[];
  presigned_url_default_ttl: number;
  presigned_url_max_ttl: number;
  password_min_length: number;
  password_min_uppercase: number;
  password_min_lowercase: number;
  password_min_digits: number;
  password_min_special: number;
  mcp_enabled: boolean;
  mcp_disable_writes: boolean;
  mcp_text_extensions: string[];
  mcp_global_max_read_bytes_mb: number;
  mcp_summary_max_keys: number;
  mcp_summary_prefix_scan_pages: number;
  mcp_list_page_size: number;
  mcp_list_max_page_size: number;
}

/**
 * Admin Settings page.
 *
 * Layout is split across three Mantine tabs (General / Security / MCP) so
 * editing each section stays focused. One shared useForm + one wrapping
 * <form> means clicking Save submits the whole config to POST /api/config
 * — which is atomic anyway, so splitting into per-tab POSTs would be a
 * fiction. Dirty state is shared across tabs: editing General then opening
 * Security and clicking Save persists both edits.
 *
 * The Save bar is sticky-pinned to the bottom of the page so it never
 * disappears below the fold no matter which tab the user is on or how
 * far down they've scrolled. It shows "You have unsaved changes" copy
 * when dirty so the user always knows their state.
 */
export function SettingsPage() {
  const form = useForm<SettingsFormValues>({
    initialValues: {
      max_client_load: 10000,
      disable_deletion: false,
      enable_lazy_loading: true,
      max_file_size_mb: 100,
      preview_text_extensions: [],
      upload_inline_extensions: [],
      presigned_url_default_ttl: 3600,
      presigned_url_max_ttl: 604800,
      password_min_length: 8,
      password_min_uppercase: 1,
      password_min_lowercase: 1,
      password_min_digits: 1,
      password_min_special: 0,
      mcp_enabled: true,
      mcp_disable_writes: false,
      mcp_text_extensions: [],
      mcp_global_max_read_bytes_mb: 10,
      mcp_summary_max_keys: 50000,
      mcp_summary_prefix_scan_pages: 20,
      mcp_list_page_size: 1000,
      mcp_list_max_page_size: 10000,
    },
    // Inline validation as the user types — so a value like 500000 in
    // "Max client load" lights up the input in red with a tooltip-style
    // helper underneath, instead of waiting until Save is clicked. Same
    // visual pattern (red border + descriptive text under the input)
    // works for any field added here later.
    validateInputOnChange: true,
    validate: {
      max_client_load: (value): string | null => {
        if (value === form.getInitialValues().max_client_load) return null;
        if (value < 1) return "Minimum is 1";
        if (value > 200000) return "Maximum is 200000";
        return null;
      },
      presigned_url_max_ttl: (value) => {
        if (value < 60) return "Minimum is 60 seconds";
        if (value > 604800) return "Maximum is 7 days";
        return null;
      },
      presigned_url_default_ttl: (value, values) => {
        if (value < 60) return "Minimum is 60 seconds";
        if (value > values.presigned_url_max_ttl)
          return "Default cannot exceed the maximum";
        return null;
      },
    },
  });

  const isDirty = form.isDirty();
  const editor = useConfigEditor(isDirty);
  const { config, revision } = editor;

  const populatedRevision = useRef(revision);
  useEffect(() => {
    if (!config) return;
    const draftDropped = populatedRevision.current !== revision;
    populatedRevision.current = revision;
    // Background refetch guard: useAdminConfig invalidates on save and may
    // also refetch on its own (the query has no staleTime: Infinity opt-out).
    // If the user has uncommitted edits, a refetch that fires while they're
    // typing would silently clobber their work via setValues(populated). The
    // dirty check bails out in that window — when the user clicks Save (or
    // Discard) we explicitly advance the baseline below, which clears
    // isDirty and lets the next refetch populate normally.
    if (form.isDirty() && !draftDropped) return;
    const populated: SettingsFormValues = {
      max_client_load: config.max_client_load,
      disable_deletion: config.disable_deletion,
      enable_lazy_loading: config.enable_lazy_loading,
      max_file_size_mb: Math.round(config.max_file_size / MB),
      preview_text_extensions: config.preview_text_extensions ?? [],
      upload_inline_extensions: config.upload_inline_extensions ?? [],
      presigned_url_default_ttl: config.presigned_url_default_ttl,
      presigned_url_max_ttl: config.presigned_url_max_ttl,
      password_min_length: config.password_min_length,
      password_min_uppercase: config.password_min_uppercase,
      password_min_lowercase: config.password_min_lowercase,
      password_min_digits: config.password_min_digits,
      password_min_special: config.password_min_special,
      mcp_enabled: config.mcp_enabled,
      mcp_disable_writes: config.mcp_disable_writes,
      mcp_text_extensions: config.mcp_text_extensions ?? [],
      // Convert bytes → MB for the NumberInput display
      mcp_global_max_read_bytes_mb: config.mcp_global_max_read_bytes / MB,
      mcp_summary_max_keys: config.mcp_summary_max_keys,
      mcp_summary_prefix_scan_pages: config.mcp_summary_prefix_scan_pages,
      mcp_list_page_size: config.mcp_list_page_size,
      mcp_list_max_page_size: config.mcp_list_max_page_size,
    };
    // setInitialValues so form.isDirty() correctly reports which fields the
    // user has actually modified (vs. fields populated from server data).
    form.setInitialValues(populated);
    form.setValues(populated);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config, revision]);

  // An outage replaces the form with the error, and Retry brings the form back. Keyboard
  // focus goes with them, unless it is somewhere else on the page.
  const [tab, setTab] = useState<string | null>("general");
  const formRef = useRef<HTMLFormElement>(null);
  const retryRef = useRef<HTMLButtonElement>(null);
  const editedField = useRef<string | null>(null);
  const wasHidden = useRef(false);
  const formHidden = config !== undefined && editor.error !== null;
  useEffect(() => {
    if (formHidden === wasHidden.current) return;
    wasHidden.current = formHidden;
    if (document.activeElement !== document.body) return;
    if (formHidden) {
      retryRef.current?.focus();
      return;
    }
    const field = formRef.current?.querySelector<HTMLElement>(
      `[data-path="${editedField.current}"]`,
    );
    const activeTab = formRef.current?.querySelector<HTMLElement>(
      '[role="tab"][aria-selected="true"]',
    );
    (field ?? activeTab)?.focus();
  }, [formHidden]);
  const rememberField = (event: FocusEvent<HTMLFormElement>): void => {
    editedField.current = event.target.getAttribute("data-path");
  };

  if (editor.isLoading) return <ConfigLoading />;

  if (editor.error) {
    return (
      <ConfigErrorState
        title="Couldn't load settings"
        error={editor.error}
        onRetry={editor.retry}
        retryRef={retryRef}
      />
    );
  }

  if (!config) return null;

  const exposedRoles = config.configuration?.endpoint_credentials ?? [];
  const readOnly = config.is_read_only === true;
  // The fields also lock while a save that names a version is on its way.
  const fieldsLocked = readOnly || editor.locked;
  // Block Save while any field fails inline validation — otherwise the user
  // could submit a known-bad value (e.g. max_client_load=500000) and watch the
  // backend bounce it with a 400. Validating client-side first keeps the
  // error close to the offending input.
  const hasValidationErrors = Object.keys(form.errors).length > 0;

  // Download the redacted config as JSON via the existing GET /api/config/export
  // endpoint. Kept outside the form (the button lives next to the page title,
  // not inside the <form> element) so the click does NOT trigger form submit.
  // Enabled regardless of readOnly mode — read-only blocks edits, not exports.
  const handleDownloadConfig = async () => {
    try {
      const blob = await exportConfig();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "config.redacted.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      // Defer revoke past the synchronous click tick — Safari/iOS can
      // otherwise cancel the in-progress download. Modern Chrome/Firefox
      // tolerate the immediate revoke, but the setTimeout(0) trick is the
      // standard defensive pattern.
      setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch {
      notifications.show({
        color: "red",
        message: "Could not download the redacted configuration. Try again.",
      });
    }
  };

  const onSubmit = form.onSubmit((values) => {
    const next: AppConfig = {
      ...toWritableConfig(config),
      max_client_load: values.max_client_load,
      disable_deletion: values.disable_deletion,
      enable_lazy_loading: values.enable_lazy_loading,
      // Preserve original byte precision when the user didn't touch the MB field
      // (handles non-MiB-aligned values from k8s ConfigMaps).
      max_file_size: form.isDirty("max_file_size_mb")
        ? values.max_file_size_mb * MB
        : config.max_file_size,
      preview_text_extensions: values.preview_text_extensions,
      upload_inline_extensions: values.upload_inline_extensions,
      presigned_url_default_ttl: values.presigned_url_default_ttl,
      presigned_url_max_ttl: values.presigned_url_max_ttl,
      password_min_length: values.password_min_length,
      password_min_uppercase: values.password_min_uppercase,
      password_min_lowercase: values.password_min_lowercase,
      password_min_digits: values.password_min_digits,
      password_min_special: values.password_min_special,
      mcp_enabled: values.mcp_enabled,
      mcp_disable_writes: values.mcp_disable_writes,
      mcp_text_extensions: values.mcp_text_extensions,
      // Same byte-precision preservation for the MCP read-cap MB field.
      mcp_global_max_read_bytes: form.isDirty("mcp_global_max_read_bytes_mb")
        ? Math.round(values.mcp_global_max_read_bytes_mb * MB)
        : config.mcp_global_max_read_bytes,
      // Plain key counts — no MB shadow field, no conversion.
      mcp_summary_max_keys: values.mcp_summary_max_keys,
      mcp_summary_prefix_scan_pages: values.mcp_summary_prefix_scan_pages,
      mcp_list_page_size: values.mcp_list_page_size,
      mcp_list_max_page_size: values.mcp_list_max_page_size,
    };
    // On success, advance the form's "baseline" to the values that exist at
    // the moment the response comes back — NOT the closure-captured `values`
    // snapshot from submit time. If the user edited a field while the POST
    // was in flight, the in-flight closure would mark those newer edits as
    // "clean" and silently lose them on the next reload. form.getValues()
    // reads the live React state, so any concurrent edits stay dirty and
    // visible.
    //
    // Why we reset here even though useSaveConfig invalidates the query:
    // the populate effect bails out when form.isDirty() is true (background
    // refetch guard), so the refetch alone can't be relied on to advance
    // the baseline after a save. Explicit reset closes that gap.
    editor.submit(next, "Settings saved", () => {
      const current = form.getValues();
      form.setInitialValues(current);
      form.resetDirty(current);
    });
  });

  const handleReset = () => {
    // Snap back to the last-saved baseline (whatever setInitialValues set
    // it to most recently — either initial server load or the previous save).
    form.reset();
  };

  return (
    <Stack gap="sm" pb={readOnly ? 0 : { base: 120, sm: 80 }}>
      <Group justify="space-between" align="flex-start">
        <Title order={2}>Settings</Title>
        <Stack gap={4}>
          <Button
            type="button"
            variant="default"
            leftSection={<Download size={14} />}
            onClick={handleDownloadConfig}
          >
            Download redacted config
          </Button>
          <Text size="xs" c="dimmed">
            {exposedRoles.length === 0 && "Credentials are omitted. "}
            This download is not a complete backup.
          </Text>
        </Stack>
      </Group>

      {exposedRoles.length > 0 && (
        <Alert color="yellow" title="The download may contain credentials">
          The endpoint URL of these roles contains credentials, a query or a
          fragment, and the download keeps it as stored:{" "}
          {exposedRoles.join(", ")}. Treat the file as a secret and correct the
          endpoints.
        </Alert>
      )}
      <ConfigNotices config={config} />
      <StaleDraftAlert editor={editor} />
      <ConfigConflictDialog editor={editor} />

      <form ref={formRef} onSubmit={onSubmit} onFocus={rememberField}>
        {/* keepMounted: keeps inactive tab panels in the DOM so their inputs
            participate in the form, screen-readers can announce them, and
            React Testing Library can find them by label without a tab click.
            Field count is small (14 total), perf cost is negligible. */}
        <Tabs value={tab} onChange={setTab} keepMounted>
          <Tabs.List>
            <Tabs.Tab value="general">General</Tabs.Tab>
            <Tabs.Tab value="security">Security</Tabs.Tab>
            <Tabs.Tab value="mcp">MCP</Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="general">
            <SettingsGeneralTab
              form={form}
              readOnly={fieldsLocked}
              maxFileSize={config.max_file_size}
            />
          </Tabs.Panel>

          <Tabs.Panel value="security">
            <SettingsSecurityTab
              form={form}
              readOnly={fieldsLocked}
              runtime={config?.auth_runtime}
            />
          </Tabs.Panel>

          <Tabs.Panel value="mcp">
            <SettingsMcpTab
              form={form}
              readOnly={fieldsLocked}
              maxReadBytes={config.mcp_global_max_read_bytes}
            />
          </Tabs.Panel>
        </Tabs>

        {/* Sticky Save bar — visible across every tab, never moves with
            content scroll. Hidden entirely in read-only mode (no edits
            possible, no Save needed). Pinned to the bottom edge of the
            main content area: `left` uses Mantine's
            `--app-shell-navbar-offset` CSS variable (0 where the navbar is a
            closed mobile menu) so the bar respects the
            sidebar width (260px expanded, 60px collapsed) and never slides
            under the navbar. */}
        {!readOnly && (
          <Paper
            p="sm"
            radius={0}
            withBorder
            // Marker for the global.css :has() rule that lifts bottom toasts
            // above this save bar so they never overlap the Save button.
            data-settings-save-bar
            // Floating chrome gets the airify surface + float shadow (same
            // treatment as BulkActionBar) — plain Paper would stay body-colored.
            bg="var(--as3m-surface)"
            style={{
              position: "fixed",
              left: "var(--app-shell-navbar-offset, 0px)",
              right: 0,
              bottom: 0,
              // Below the navbar (100), which covers the page as a mobile menu.
              zIndex: 99,
              borderLeft: 0,
              borderRight: 0,
              borderBottom: 0,
              boxShadow: "var(--as3m-shadow-float)",
            }}
          >
            <Group justify="flex-end" gap="sm" px="md">
              {isDirty && (
                <Text size="sm" c="dimmed" mr="auto">
                  {editor.stale
                    ? "Configuration changed"
                    : "You have unsaved changes"}
                </Text>
              )}
              <Button
                variant="default"
                onClick={handleReset}
                disabled={!isDirty || editor.saving}
              >
                Discard
              </Button>
              <Button
                type="submit"
                loading={editor.saving}
                // Belt-and-braces: Mantine's `loading` prop hides the label
                // and shows a spinner, but in v8 it does not unconditionally
                // block clicks (the underlying button stays enabled unless
                // disabled is also set). Without this extra guard a rapid
                // double-click during the network round-trip fires two
                // POST /api/config calls — same bug pattern flagged on the
                // RoleDrawer Save button in PR #24.
                disabled={
                  !isDirty ||
                  editor.saving ||
                  editor.stale ||
                  hasValidationErrors
                }
              >
                Save settings
              </Button>
            </Group>
          </Paper>
        )}
      </form>
    </Stack>
  );
}
