import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MantineProvider } from "@mantine/core";
import { Notifications, notifications } from "@mantine/notifications";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { RolesPage } from "@/pages/admin/RolesPage";
import { SettingsPage } from "@/pages/admin/SettingsPage";
import { ApiError } from "@/utils/apiError";
import type { AppConfig, AppRole, ConfigurationState } from "@/types/api";

vi.mock("@/features/admin/api/adminApi", () => ({
  getConfig: vi.fn(),
  saveConfig: vi.fn(),
  exportConfig: vi.fn(),
}));
import { getConfig, saveConfig } from "@/features/admin/api/adminApi";

const CONFLICT_TEXT =
  "Someone changed the configuration after you opened this page. Your edits have not been saved.";
const RELOAD = "Reload and discard my edits";

const conflict = () =>
  new ApiError(412, "Precondition Failed", {
    detail: {
      code: "CONFIG_CONFLICT",
      message: "The configuration changed.",
      current_generation: "8",
    },
  });

const outage = () =>
  new ApiError(503, "Service Unavailable", {
    detail: {
      code: "CONFIG_UNAVAILABLE",
      message: "The configuration is unavailable.",
    },
  });

const files = {
  name: "Files",
  type: "default",
  description: "team files",
  allowed_buckets: ["one"],
  available: true,
  sse_approved: false,
} as AppRole;

function stored(
  overrides: Partial<AppConfig> = {},
  state: Partial<ConfigurationState> = {},
): AppConfig {
  return {
    schema_version: 2,
    generation: "7",
    configuration: {
      mode: "database",
      endpoint_policy: "strict",
      key_state: "available",
      warnings: [],
      ...state,
    },
    roles: [files],
    enable_lazy_loading: true,
    max_file_size: 100 * 1024 * 1024,
    max_client_load: 10000,
    presigned_url_default_ttl: 3600,
    presigned_url_max_ttl: 604800,
    disable_deletion: false,
    is_read_only: false,
    password_min_length: 8,
    password_min_uppercase: 0,
    password_min_lowercase: 0,
    password_min_digits: 0,
    password_min_special: 0,
    mcp_enabled: true,
    mcp_disable_writes: false,
    mcp_text_extensions: [],
    mcp_global_max_read_bytes: 10 * 1024 * 1024,
    mcp_summary_max_keys: 50000,
    mcp_summary_prefix_scan_pages: 20,
    mcp_list_page_size: 1000,
    mcp_list_max_page_size: 10000,
    ...overrides,
  } as AppConfig;
}

function open(path: string) {
  return openWithClient(path).user;
}

function openWithClient(path: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MantineProvider>
        <Notifications />
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/admin/settings" element={<SettingsPage />} />
            <Route path="/admin/roles" element={<RolesPage />} />
            <Route path="/admin/roles/new" element={<RolesPage />} />
            <Route path="/admin/roles/:roleName" element={<RolesPage />} />
          </Routes>
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
  return { user: userEvent.setup(), client: qc };
}

const maxLoad = () =>
  screen.findByLabelText("Max client load", { selector: "input" });
const savedRole = (name: string) =>
  vi
    .mocked(saveConfig)
    .mock.calls[0]![0].roles.find((role) => role.name === name);

beforeEach(() => {
  notifications.clean();
  vi.mocked(getConfig).mockReset();
  vi.mocked(saveConfig).mockReset();
});

describe("settings with versions", () => {
  async function editAndSave(value = "500") {
    const user = open("/admin/settings");
    const input = await maxLoad();
    await user.clear(input);
    await user.type(input, value);
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    return user;
  }

  it("says where the settings are stored and who controls the protected ones", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({
        auth_runtime: {
          oidc_enabled: false,
          effective_local_login: "on",
        } as unknown as AppConfig["auth_runtime"],
      }),
    );
    open("/admin/settings");
    expect(
      await screen.findByText("Settings are stored in the database."),
    ).toBeInTheDocument();
    expect(
      // Mantine renders the panels of inactive tabs a moment later.
      await screen.findByText(
        /Controlled by the operator\. Use asm config set/,
      ),
    ).toBeInTheDocument();
  });

  it("saves over the version it was loaded with", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored());
    vi.mocked(saveConfig).mockResolvedValue({});
    await editAndSave();
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const [config, generation] = vi.mocked(saveConfig).mock.calls[0]!;
    expect(generation).toBe("7");
    expect(config.schema_version).toBe(2);
    expect(config.max_client_load).toBe(500);
  });

  it("locks the fields while the save is on its way", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored());
    vi.mocked(saveConfig).mockReturnValue(new Promise(() => {}));
    await editAndSave();
    const input = await maxLoad();
    await waitFor(() => expect(input).toBeDisabled());
  });

  it("keeps the draft after a conflict and does not let it be saved again", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockResolvedValue(
      stored({ generation: "8", max_client_load: 900 }),
    );
    vi.mocked(saveConfig).mockRejectedValue(conflict());
    const user = await editAndSave();

    const dialog = await screen.findByRole("dialog", {
      name: "Configuration changed",
    });
    expect(within(dialog).getByText(CONFLICT_TEXT)).toBeInTheDocument();
    await user.click(
      within(dialog).getByRole("button", { name: "Keep editing" }),
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );

    // The newer version has been fetched by now, and must not reach the draft.
    expect(getConfig).toHaveBeenCalledTimes(2);
    expect(await maxLoad()).toHaveValue("500");
    expect(
      screen.getByRole("button", { name: "Save settings" }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: RELOAD })).toBeInTheDocument();
    expect(saveConfig).toHaveBeenCalledTimes(1);
    // The dialog is the message: no toast next to it.
    expect(
      screen.queryByText("The configuration changed."),
    ).not.toBeInTheDocument();
  });

  it("asks before it discards the draft, then saves over the new version", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockResolvedValue(
      stored({ generation: "8", max_client_load: 900 }),
    );
    vi.mocked(saveConfig).mockRejectedValueOnce(conflict());
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = await editAndSave();

    const dialog = await screen.findByRole("dialog", {
      name: "Configuration changed",
    });
    await user.click(within(dialog).getByRole("button", { name: RELOAD }));
    expect(
      await within(dialog).findByText(
        "Discard your unsaved changes and load the current configuration?",
      ),
    ).toBeInTheDocument();
    expect(await maxLoad()).toHaveValue("500");
    await user.click(
      within(dialog).getByRole("button", { name: "Reload configuration" }),
    );
    const input = await maxLoad();
    await waitFor(() => expect(input).toHaveValue("900"));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );

    await user.clear(input);
    await user.type(input, "600");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(2));
    expect(vi.mocked(saveConfig).mock.calls[1]![1]).toBe("8");
  });

  it("goes on from what the server stored even when reloading it fails", async () => {
    const withRules = (rules: unknown[]) =>
      ({ oidc: { role_mapping: { rules } } }) as unknown as AppConfig["auth"];
    const rule = { claim: "groups", value: "gone", roles: ["Gone"] };
    vi.mocked(getConfig).mockResolvedValueOnce(
      stored({ auth: withRules([rule]) }),
    );
    vi.mocked(getConfig).mockRejectedValue(new TypeError("Failed to fetch"));
    // The server dropped a rule: sending it again would restore it.
    vi.mocked(saveConfig).mockResolvedValueOnce({
      config: stored({
        generation: "8",
        max_client_load: 500,
        auth: withRules([]),
      }),
    });
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = await editAndSave();
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    expect(await maxLoad()).toHaveValue("500");

    const input = await maxLoad();
    await user.clear(input);
    await user.type(input, "600");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(2));
    const [config, generation] = vi.mocked(saveConfig).mock.calls[1]!;
    expect(generation).toBe("8");
    expect(config.max_client_load).toBe(600);
    expect(config.auth).toEqual(withRules([]));
  });

  it("hides the form during an outage and brings the draft back with its own version", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockRejectedValueOnce(outage());
    vi.mocked(getConfig).mockResolvedValue(
      stored({ generation: "8", max_client_load: 900 }),
    );
    vi.mocked(saveConfig).mockResolvedValue({});
    const { user, client } = openWithClient("/admin/settings");
    const input = await maxLoad();
    await user.clear(input);
    await user.type(input, "500");
    void client.invalidateQueries();

    expect(
      await screen.findByText("The configuration is unavailable."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Save settings" }),
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await maxLoad()).toHaveValue("500");
    await user.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveConfig).mock.calls[0]![1]).toBe("7");
  });

  it("returns the keyboard to the edited field of its tab after an outage", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockRejectedValueOnce(outage());
    vi.mocked(getConfig).mockResolvedValue(stored());
    const { user, client } = openWithClient("/admin/settings");
    await user.click(await screen.findByRole("tab", { name: "MCP" }));
    const pageSize = () =>
      screen.findByLabelText(/Default list page size/, { selector: "input" });
    const input = await pageSize();
    await user.clear(input);
    await user.type(input, "200");
    void client.invalidateQueries();

    const retry = await screen.findByRole("button", { name: "Retry" });
    await waitFor(() => expect(retry).toHaveFocus());
    await user.keyboard("{Enter}");
    const restored = await pageSize();
    await waitFor(() => expect(restored).toHaveFocus());
    expect(restored).toHaveValue("200");
    expect(screen.getByRole("tab", { name: "MCP" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("offers Retry instead of a form when the configuration can't be loaded", async () => {
    vi.mocked(getConfig).mockRejectedValueOnce(outage());
    vi.mocked(getConfig).mockResolvedValue(stored());
    const user = open("/admin/settings");
    expect(
      await screen.findByText("The configuration is unavailable."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Save settings" }),
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await maxLoad()).toHaveValue("10000");
  });

  it("is read-only in managed mode and names the operator's file", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({ is_read_only: true, generation: null }, { mode: "managed" }),
    );
    open("/admin/settings");
    expect(
      await screen.findByText(
        "These settings are managed by the operator's file. Changes to that file are applied automatically.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/mounted read-only/i)).not.toBeInTheDocument();
    expect(await maxLoad()).toBeDisabled();
  });

  it.each(["missing", "mismatch"] as const)(
    "warns about unreadable credentials when the key is %s",
    async (key_state) => {
      vi.mocked(getConfig).mockResolvedValue(
        stored({}, { key_state, warnings: ["ENDPOINT_COMPATIBILITY"] }),
      );
      open("/admin/settings");
      expect(
        await screen.findByText(/Stored storage credentials can't be read/),
      ).toBeInTheDocument();
      expect(
        screen.getByText(/Private storage access was preserved during upgrade/),
      ).toBeInTheDocument();
    },
  );
});

describe("bucket access of a role", () => {
  it.each([
    [null, "All buckets"],
    [["one"], "Selected buckets"],
    [[], "No buckets"],
  ])("opens %j as %s", async (allowed_buckets, label) => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({ roles: [{ ...files, allowed_buckets }] }),
    );
    open("/admin/roles/Files");
    expect(await screen.findByRole("radio", { name: label })).toBeChecked();
  });

  it("does not call a role without buckets unrestricted", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({ roles: [{ ...files, allowed_buckets: [] }] }),
    );
    open("/admin/roles");
    expect(await screen.findByText("No buckets")).toBeInTheDocument();
    expect(screen.queryByText("All buckets")).not.toBeInTheDocument();
  });

  it("asks before it takes every bucket away, and sends an empty list", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored());
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = open("/admin/roles/Files");
    await user.click(await screen.findByRole("radio", { name: "No buckets" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Remove bucket access?",
    });
    expect(
      within(dialog).getByText(
        "People keep this role, but it will no longer allow access to any bucket.",
      ),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(
      screen.getByRole("radio", { name: "Selected buckets" }),
    ).toBeChecked();
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Remove bucket access?" }),
      ).not.toBeInTheDocument(),
    );

    await user.click(screen.getByRole("radio", { name: "No buckets" }));
    await user.click(
      await screen.findByRole("button", { name: "Set no buckets" }),
    );
    await waitFor(() =>
      expect(screen.getByRole("radio", { name: "No buckets" })).toBeChecked(),
    );
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    expect(savedRole("Files")!.allowed_buckets).toEqual([]);
  });

  it("sends null for every bucket", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored());
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = open("/admin/roles/Files");
    await user.click(await screen.findByRole("radio", { name: "All buckets" }));
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    expect(savedRole("Files")!.allowed_buckets).toBeNull();
  });

  it("refuses a selection without buckets", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({ roles: [{ ...files, allowed_buckets: null }] }),
    );
    const user = open("/admin/roles/Files");
    await user.click(
      await screen.findByRole("radio", { name: "Selected buckets" }),
    );
    await user.click(screen.getByRole("button", { name: /^save/i }));
    expect(
      await screen.findByText(
        "Select at least one bucket, or choose No buckets.",
      ),
    ).toBeInTheDocument();
    expect(saveConfig).not.toHaveBeenCalled();
  });
});

describe("roles with versions", () => {
  const broken = {
    name: "Broken",
    type: "azure",
    description: { not: "text" },
    allowed_buckets: "one",
    available: false,
    unavailable_code: "ROLE_INVALID",
    unavailable_reason: "unknown type",
  } as unknown as AppRole;
  const approved = {
    name: "Sealed",
    type: "s3_compatible",
    endpoint_url: "https://s3.example.com",
    access_key_id: "K",
    sse_type: "SSE-C",
    allowed_buckets: ["one"],
    available: true,
    sse_approved: true,
  } as AppRole;

  it("sends an unusable role back as received when another one is saved", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored({ roles: [files, broken] }));
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = open("/admin/roles/Files");
    const description = await screen.findByLabelText("Description");
    await user.clear(description);
    await user.type(description, "renamed");
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    expect(savedRole("Files")!.description).toBe("renamed");
    expect(savedRole("Broken")).toEqual({
      name: "Broken",
      type: "azure",
      description: { not: "text" },
      allowed_buckets: "one",
    });
  });

  it("keeps a role waiting for approval after a save whose reload fails", async () => {
    const waiting = {
      ...approved,
      available: false,
      unavailable_code: "ROLE_OPERATOR_APPROVAL_REQUIRED",
      sse_approved: false,
    } as AppRole;
    vi.mocked(getConfig).mockResolvedValueOnce(stored({ roles: [waiting] }));
    vi.mocked(getConfig).mockRejectedValue(new TypeError("Failed to fetch"));
    vi.mocked(saveConfig).mockResolvedValue({
      config: stored({
        generation: "8",
        roles: [{ ...waiting, description: "edited" }],
      }),
    });
    const user = open("/admin/roles/Sealed");
    await user.type(await screen.findByLabelText("Description"), "edited");
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("edited")).toBeInTheDocument();
    expect(screen.getByText("Operator approval required")).toBeInTheDocument();
  });

  it("shows why a role can't be used; one of an unknown type can only be deleted", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored({ roles: [broken] }));
    open("/admin/roles");
    expect(await screen.findByText("Role unavailable")).toBeInTheDocument();
    expect(screen.getByText("unknown type")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit Broken" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Delete Broken" })).toBeEnabled();
  });

  it("lets only the three open fields of an approved connection change", async () => {
    vi.mocked(getConfig).mockResolvedValue(stored({ roles: [approved] }));
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = open("/admin/roles/Sealed");
    expect(
      await screen.findByText(/The operator approved this connection/),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/^endpoint url/i)).toBeDisabled();
    await user.type(screen.getByLabelText("Description"), "sealed");
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const { available: _a, sse_approved: _s, ...received } = approved;
    expect(savedRole("Sealed")).toEqual({
      ...received,
      description: "sealed",
      allow_delete: true,
    });
  });

  it("does not take a new secret while the key is unusable", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored(
        { roles: [{ ...approved, sse_type: null, sse_approved: false }] },
        { key_state: "missing" },
      ),
    );
    open("/admin/roles/Sealed");
    expect(await screen.findByLabelText(/^secret access key/i)).toBeDisabled();
  });

  it("keeps the role draft after a conflict and starts again after a reload", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    // The role itself did not change: the form must still drop the draft.
    vi.mocked(getConfig).mockResolvedValue(
      stored({ generation: "8", max_client_load: 900 }),
    );
    vi.mocked(saveConfig).mockRejectedValue(conflict());
    const user = open("/admin/roles/Files");
    const description = await screen.findByLabelText("Description");
    await user.clear(description);
    await user.type(description, "draft");
    await user.click(screen.getByRole("button", { name: /^save/i }));

    await user.click(
      await screen.findByRole("button", { name: "Keep editing" }),
    );
    expect(screen.getByLabelText("Description")).toHaveValue("draft");
    expect(screen.getByRole("button", { name: /^save/i })).toBeDisabled();
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Configuration changed" }),
      ).not.toBeInTheDocument(),
    );

    await user.click(screen.getByRole("button", { name: RELOAD }));
    await user.click(
      await screen.findByRole("button", { name: "Reload configuration" }),
    );
    await waitFor(() =>
      expect(screen.getByLabelText("Description")).toHaveValue("team files"),
    );
    expect(screen.getByRole("button", { name: /^save/i })).toBeEnabled();
  });

  it("locks an open role form during an outage and keeps its draft", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockRejectedValueOnce(outage());
    vi.mocked(getConfig).mockResolvedValue(stored());
    const { user, client } = openWithClient("/admin/roles/Files");
    const description = await screen.findByLabelText("Description");
    await user.clear(description);
    await user.type(description, "draft");
    void client.invalidateQueries();

    expect(
      await screen.findByText("The configuration is unavailable."),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Description")).toBeDisabled();
    expect(screen.getByRole("button", { name: /^save/i })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.getByLabelText("Description")).toBeEnabled(),
    );
    expect(screen.getByLabelText("Description")).toHaveValue("draft");
  });

  it("does not retry a refused deletion", async () => {
    vi.mocked(getConfig).mockResolvedValueOnce(stored());
    vi.mocked(getConfig).mockResolvedValue(stored({ generation: "8" }));
    vi.mocked(saveConfig).mockRejectedValue(conflict());
    const user = open("/admin/roles");
    await user.click(
      await screen.findByRole("button", { name: "Delete Files" }),
    );
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    expect(await screen.findByText(CONFLICT_TEXT)).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.queryByText("Confirm deletion")).not.toBeInTheDocument(),
    );
    expect(saveConfig).toHaveBeenCalledTimes(1);
    expect(vi.mocked(saveConfig).mock.calls[0]![1]).toBe("7");
    expect(screen.getByText("Files")).toBeInTheDocument();
  });

  it("explains an empty managed configuration", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({ roles: [], is_read_only: true }, { mode: "managed" }),
    );
    open("/admin/roles");
    expect(
      await screen.findByText(
        "No roles are defined in the managed configuration.",
      ),
    ).toBeInTheDocument();
  });
});

describe("config.json, without versions", () => {
  it("keeps the 1.x bucket field, meaning and save", async () => {
    vi.mocked(getConfig).mockResolvedValue(
      stored({
        schema_version: undefined,
        generation: undefined,
        configuration: undefined,
        roles: [{ name: "Files", type: "default", allowed_buckets: [] }],
      }),
    );
    vi.mocked(saveConfig).mockResolvedValue({});
    const user = open("/admin/roles/Files");
    const description = await screen.findByLabelText("Description");
    expect(
      screen.queryByRole("radio", { name: "No buckets" }),
    ).not.toBeInTheDocument();
    expect(screen.getByText("All buckets")).toBeInTheDocument();
    await user.type(description, "x");
    await user.click(screen.getByRole("button", { name: /^save/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const [config, generation] = vi.mocked(saveConfig).mock.calls[0]!;
    expect(config).not.toHaveProperty("schema_version");
    expect(generation).toBeUndefined();
  });
});
