import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { Notifications, notifications } from "@mantine/notifications";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { RolesPage } from "@/pages/admin/RolesPage";

vi.mock("@/features/admin/api/adminApi", () => ({
  getConfig: vi.fn(),
  saveConfig: vi.fn(),
}));
import { getConfig, saveConfig } from "@/features/admin/api/adminApi";

const baseRole = {
  name: "Default",
  type: "default" as const,
  description: "",
  allowed_buckets: null,
};
const r2Role = {
  name: "R2",
  type: "s3_compatible" as const,
  description: "Cloudflare R2 prod",
  allowed_buckets: ["bucket-a", "bucket-b"],
  endpoint_url: "https://x.r2.cloudflarestorage.com",
  access_key_id: "K",
  secret_access_key: "S",
  region: "auto",
};
const baseConfig = {
  roles: [baseRole, r2Role],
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
  // Deliberately NOT the SettingsPage form defaults (50000/20/1000/10000) —
  // distinct values so an assertion on the save payload can't pass by
  // coincidence if toWritableConfig's allowlist ever drops one of these keys.
  mcp_summary_max_keys: 42000,
  mcp_summary_prefix_scan_pages: 17,
  mcp_list_page_size: 750,
  mcp_list_max_page_size: 8500,
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MantineProvider>
        <Notifications />
        <MemoryRouter>
          <RolesPage />
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
}

function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MantineProvider>
        <Notifications />
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/admin/roles" element={<RolesPage />} />
            <Route path="/admin/roles/new" element={<RolesPage />} />
            <Route path="/admin/roles/:roleName" element={<RolesPage />} />
          </Routes>
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
}

describe("RolesPage", () => {
  beforeEach(() => {
    vi.mocked(getConfig).mockReset();
    vi.mocked(saveConfig).mockReset();
  });

  it("renders roles in a table with name, type badge, bucket count, description", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderPage();

    await waitFor(() => expect(screen.getByText("Default")).toBeInTheDocument());
    expect(screen.getByText("R2")).toBeInTheDocument();
    // Type badges — human labels from roleTypeMeta (raw values stay wizard-only)
    expect(screen.getByText("AWS chain")).toBeInTheDocument();
    expect(screen.getByText("S3-compatible")).toBeInTheDocument();
    // Bucket count for R2 (2 buckets)
    expect(screen.getByText("2 buckets")).toBeInTheDocument();
    // Description for R2
    expect(screen.getByText("Cloudflare R2 prod")).toBeInTheDocument();
  });

  it("shows EmptyState with Add role CTA when there are no roles", async () => {
    vi.mocked(getConfig).mockResolvedValue({ ...baseConfig, roles: [] });
    renderPage();

    await waitFor(() => expect(screen.getByText(/no roles defined/i)).toBeInTheDocument());
    expect(screen.getByRole("button", { name: /add role/i })).toBeInTheDocument();
  });

  it("hides Add role CTA in EmptyState when read-only", async () => {
    vi.mocked(getConfig).mockResolvedValue({ ...baseConfig, roles: [], is_read_only: true });
    renderPage();
    await waitFor(() => expect(screen.getByText(/no roles defined/i)).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: /add role/i })).not.toBeInTheDocument();
  });

  it("disables Edit and Delete buttons + Add role when read-only", async () => {
    vi.mocked(getConfig).mockResolvedValue({ ...baseConfig, is_read_only: true });
    renderPage();

    await waitFor(() => expect(screen.getByText("Default")).toBeInTheDocument());
    expect(screen.getByRole("button", { name: /add role/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /edit Default/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /delete Default/i })).toBeDisabled();
  });

  it("deletes a role through ConfirmDeleteModal", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    vi.mocked(saveConfig).mockResolvedValue({});
    renderPage();

    await waitFor(() => expect(screen.getByText("R2")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /delete R2/i }));

    // ConfirmDeleteModal opens — match its title (not generic /delete/i which
    // also matches the per-row Delete button + "...This cannot be undone." copy).
    await waitFor(() =>
      expect(screen.getByText(/confirm deletion/i)).toBeInTheDocument(),
    );
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /^delete$/i }));

    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const submitted = vi.mocked(saveConfig).mock.calls[0]![0];
    // R2 removed from roles, Default still there
    expect(submitted.roles).toHaveLength(1);
    expect(submitted.roles[0]!.name).toBe("Default");
    // Guard against toWritableConfig's allowlist silently dropping the
    // big-bucket MCP keys on a role save that doesn't touch them itself —
    // onConfirmDelete spreads ...toWritableConfig(config) with no override,
    // so a missing key here would come back undefined, not just wrong.
    expect(submitted.mcp_summary_max_keys).toBe(42000);
    expect(submitted.mcp_summary_prefix_scan_pages).toBe(17);
    expect(submitted.mcp_list_page_size).toBe(750);
    expect(submitted.mcp_list_max_page_size).toBe(8500);
  });

  it("renders error EmptyState when getConfig fails", async () => {
    vi.mocked(getConfig).mockRejectedValue(new Error("boom"));
    renderPage();
    await waitFor(() => expect(screen.getByText(/couldn't load roles/i)).toBeInTheDocument());
  });

  it("renders amber Badge for unrestricted role and dimmed text for >0 buckets", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderPage();

    await waitFor(() => expect(screen.getByText("Default")).toBeInTheDocument());

    // Unrestricted (0-bucket) row: text lives inside a Mantine Badge (root
    // element has class matching /mantine-Badge-root/). The dimmed Text variant
    // uses a <p> with a different className family, distinguishing the two.
    const zeroBadge = screen.getByText("All buckets");
    expect(zeroBadge.closest("[class*='mantine-Badge-root']")).not.toBeNull();

    // 2-bucket row: text is a plain dimmed Text — should NOT be inside a Badge.
    const twoText = screen.getByText("2 buckets");
    expect(twoText.closest("[class*='mantine-Badge-root']")).toBeNull();
  });

  it("opens the create-role drawer when navigated to /admin/roles/new", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderAt("/admin/roles/new");

    // Wait for the list to render — the drawer is mounted alongside it.
    await waitFor(() => expect(screen.getByText("Default")).toBeInTheDocument());

    // Drawer header reads "Create role" in create mode.
    expect(screen.getByText(/create role/i)).toBeInTheDocument();
    // Step 1 picker shows the AWS credential chain radio.
    expect(
      screen.getByRole("radio", { name: /AWS credential chain/i }),
    ).toBeInTheDocument();
  });

  it("opens the edit-role drawer pre-filled when navigated to /admin/roles/:name", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderAt("/admin/roles/R2");

    await waitFor(() =>
      expect(screen.getByText(/edit role: R2/i)).toBeInTheDocument(),
    );

    const nameInput = screen.getByRole("textbox", { name: /^name/i });
    expect(nameInput).toHaveValue("R2");
    expect(nameInput).toBeDisabled();

    // Type-picker locked in edit mode — every radio disabled.
    const radios = within(
      screen.getAllByRole("radiogroup")[0]!,
    ).getAllByRole("radio");
    expect(radios.length).toBe(5);
    radios.forEach((r) => expect(r).toBeDisabled());
  });

  it("Cancel in the edit drawer navigates back to /admin/roles", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderAt("/admin/roles/R2");

    await waitFor(() =>
      expect(screen.getByText(/edit role: R2/i)).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByRole("button", { name: /cancel/i }));

    // Drawer closed via URL change → "Edit role: R2" title is gone.
    await waitFor(() =>
      expect(screen.queryByText(/edit role: R2/i)).not.toBeInTheDocument(),
    );
    // The list stays visible behind/after the closed drawer.
    expect(screen.getByText("Default")).toBeInTheDocument();
    expect(screen.getByText("R2")).toBeInTheDocument();
  });

  it("redirects to /admin/roles with a notification when the role does not exist", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderAt("/admin/roles/Nonexistent");

    // Notification appears — Notifications harness renders messages into the DOM.
    await waitFor(
      () =>
        expect(
          screen.getByText(/role "Nonexistent" not found/i),
        ).toBeInTheDocument(),
      { timeout: 2000 },
    );

    // Drawer closed (no edit-title), list visible.
    expect(screen.queryByText(/edit role: Nonexistent/i)).not.toBeInTheDocument();
    expect(screen.getByText("R2")).toBeInTheDocument();
  });

  it("preserves the existing secret when Save is clicked without typing one", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    vi.mocked(saveConfig).mockResolvedValue({});
    renderAt("/admin/roles/R2");

    await waitFor(() =>
      expect(screen.getByText(/edit role: R2/i)).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByRole("button", { name: /save changes/i }));

    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const submitted = vi.mocked(saveConfig).mock.calls[0]![0];
    const r2 = submitted.roles.find((r) => r.name === "R2");
    // Parent merge attaches the original secret because the drawer emitted "".
    expect(r2?.secret_access_key).toBe("S");
    // Guard against toWritableConfig's allowlist silently dropping the
    // big-bucket MCP keys on a role save — onSubmitRole's edit-mode branch
    // spreads ...toWritableConfig(config) with no override for these keys,
    // so a missing key here would come back undefined, not just wrong.
    expect(submitted.mcp_summary_max_keys).toBe(42000);
    expect(submitted.mcp_summary_prefix_scan_pages).toBe(17);
    expect(submitted.mcp_list_page_size).toBe(750);
    expect(submitted.mcp_list_max_page_size).toBe(8500);
  });

  it("uses the new secret when one is typed in the edit drawer", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    vi.mocked(saveConfig).mockResolvedValue({});
    renderAt("/admin/roles/R2");

    await waitFor(() =>
      expect(screen.getByText(/edit role: R2/i)).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByLabelText(/^secret access key/i), {
      target: { value: "NEWSECRET" },
    });
    fireEvent.click(screen.getByRole("button", { name: /save changes/i }));

    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    const submitted = vi.mocked(saveConfig).mock.calls[0]![0];
    const r2 = submitted.roles.find((r) => r.name === "R2");
    expect(r2?.secret_access_key).toBe("NEWSECRET");
  });

  it("clicking the row Edit button navigates to /admin/roles/:name and opens the drawer", async () => {
    vi.mocked(getConfig).mockResolvedValue(baseConfig);
    renderAt("/admin/roles");

    await waitFor(() => expect(screen.getByText("R2")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /edit R2/i }));

    await waitFor(() =>
      expect(screen.getByText(/edit role: R2/i)).toBeInTheDocument(),
    );
  });
});


it("shows no delete and preserves the flag in writable configuration", async () => {
  const config = { ...baseConfig, roles: [{ ...baseRole, allow_delete: false }] };
  vi.mocked(getConfig).mockResolvedValue(config);
  renderPage();
  expect(await screen.findByText("no delete")).toBeInTheDocument();
  const { toWritableConfig } = await import("@/features/admin/api/configShape");
  expect(toWritableConfig(config).roles[0].allow_delete).toBe(false);
});


it.each([null, "false", 0])("shows no delete for invalid permission %s", async (allow_delete) => {
  vi.mocked(getConfig).mockResolvedValue({
    ...baseConfig, roles: [{ ...baseRole, allow_delete }],
  } as unknown as Awaited<ReturnType<typeof getConfig>>);
  renderPage();
  expect(await screen.findByText("no delete")).toBeInTheDocument();
});

describe("RolesPage roles set by environment variables", () => {
  const envRole = {
    name: "local",
    type: "s3_compatible" as const,
    description: "Set by environment variables (S3_1_*)",
    endpoint_url: "http://minio:9000",
    access_key_id: "smokeadmin",
    managed_by_env: true,
  };
  const envConfig = { ...baseConfig, roles: [envRole, r2Role] };

  beforeEach(() => {
    vi.mocked(getConfig).mockReset();
    vi.mocked(saveConfig).mockReset();
    // Toasts from earlier tests share Mantine's global store and its queue.
    notifications.clean();
    notifications.cleanQueue();
  });

  it("shows the From environment badge with its explanation and docs link", async () => {
    vi.mocked(getConfig).mockResolvedValue(envConfig);
    renderPage();
    const badge = await screen.findByRole("button", {
      name: "From environment",
    });
    expect(screen.getAllByText("From environment")).toHaveLength(1);
    fireEvent.click(badge);
    expect(
      await screen.findByText(
        "Set by environment variables. Change them and restart to edit this role.",
      ),
    ).toBeInTheDocument();
    // Popover content is in a transitioning portal (not yet "accessible" in
    // jsdom), so check the anchor element itself.
    const link = screen.getByText("How it works").closest("a");
    expect(link).toHaveAttribute(
      "href",
      "https://kruchenburger.github.io/another-s3-manager/migrating-from-s3manager/",
    );
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("disables Edit and Delete for the env role only", async () => {
    vi.mocked(getConfig).mockResolvedValue(envConfig);
    renderPage();
    await screen.findByText("local");
    expect(screen.getByRole("button", { name: /edit local/i })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: /delete local/i }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: /edit R2/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /add role/i })).toBeEnabled();
  });

  it("leaves the env role out when deleting another role", async () => {
    vi.mocked(getConfig).mockResolvedValue(envConfig);
    vi.mocked(saveConfig).mockResolvedValue({});
    renderPage();
    await screen.findByText("R2");
    fireEvent.click(screen.getByRole("button", { name: /delete R2/i }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /^delete$/i }));
    await waitFor(() => expect(saveConfig).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveConfig).mock.calls[0]![0].roles).toEqual([]);
  });

  it("bounces a direct edit URL for an env role with the same explanation", async () => {
    vi.mocked(getConfig).mockResolvedValue(envConfig);
    renderAt("/admin/roles/local");
    expect(
      await screen.findByText(
        "Set by environment variables. Change them and restart to edit this role.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/edit role/i)).not.toBeInTheDocument();
  });
});
