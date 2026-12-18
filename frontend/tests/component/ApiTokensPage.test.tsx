import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MantineProvider } from "@mantine/core";
import { Notifications } from "@mantine/notifications";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ApiError } from "@/utils/apiError";
import { formatLocaleDateTime } from "@/utils/formatDate";

const useMyTokensMock = vi.fn();
vi.mock("@/features/tokens/hooks/useMyTokens", () => ({
  useMyTokens: () => useMyTokensMock(),
}));
vi.mock("@/features/tokens/hooks/useCreateToken", () => ({
  useCreateMyToken: () => ({ mutate: vi.fn(), isPending: false }),
}));
vi.mock("@/features/tokens/hooks/useDeleteToken", () => ({
  useDeleteMyToken: () => ({ mutateAsync: vi.fn(), isPending: false }),
}));
vi.mock("@/features/tokens/hooks/useUpdateToken", () => ({
  useUpdateMyToken: () => ({ mutateAsync: vi.fn(), isPending: false }),
}));

const useMeMock = vi.fn();
vi.mock("@/features/auth/hooks/useMe", () => ({ useMe: () => useMeMock() }));
const useConnectedAppsMock = vi.fn();
vi.mock("@/features/oauth/hooks/useConnectedApps", () => ({
  useConnectedApps: () => useConnectedAppsMock(),
}));
vi.mock("@/features/oauth/hooks/useDisconnectApp", () => ({
  useDisconnectApp: () => ({ mutate: vi.fn(), isPending: false }),
}));

import { ApiTokensPage } from "@/pages/ApiTokensPage";

function setMcp(mcp: { enabled: boolean; connect_apps: boolean; personal_tokens: boolean }, isAdmin = false) {
  useMeMock.mockReturnValue({ data: { username: "kits", is_admin: isAdmin, mcp } });
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <MantineProvider>
      <Notifications />
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiTokensPage />
        </MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

describe("ApiTokensPage error rendering", () => {
  beforeEach(() => {
    useMyTokensMock.mockReset();
    setMcp({ enabled: true, connect_apps: false, personal_tokens: true });
    useConnectedAppsMock.mockReturnValue({ data: { apps: [] }, isLoading: false, error: null });
  });

  it("renders QueryErrorState when useMyTokens fails", () => {
    useMyTokensMock.mockReturnValue({
      data: undefined,
      isLoading: false,
      error: new ApiError(500, "Internal Server Error", {
        detail: { code: "INTERNAL", message: "Server error — see logs" },
      }),
    });
    renderPage();
    expect(screen.getByText(/couldn't load tokens/i)).toBeInTheDocument();
    expect(screen.getByText("Server error — see logs")).toBeInTheDocument();
    // The token table must NOT render when there is an error.
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("renders the table normally when there is no error", () => {
    useMyTokensMock.mockReturnValue({
      data: { tokens: [], used: 0, limit: 5 },
      isLoading: false,
      error: null,
    });
    renderPage();
    expect(screen.queryByText(/couldn't load tokens/i)).not.toBeInTheDocument();
    expect(screen.getByText(/used 0 of 5 token slots/i)).toBeInTheDocument();
  });
});

describe("ApiTokensPage MCP access (1.8.0)", () => {
  beforeEach(() => {
    useMyTokensMock.mockReturnValue({ data: { tokens: [], used: 0, limit: 5 }, isLoading: false, error: null });
    useConnectedAppsMock.mockReturnValue({ data: { apps: [] }, isLoading: false, error: null });
  });

  it("shows connected apps above the personal tokens when connecting is on", () => {
    setMcp({ enabled: true, connect_apps: true, personal_tokens: true });
    renderPage();
    const connected = screen.getByRole("heading", { name: "Connected apps" });
    const personal = screen.getByRole("heading", { name: "Personal tokens" });
    expect(connected.compareDocumentPosition(personal) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText(/No connected apps/)).toBeInTheDocument();
  });

  it("hides connected apps when connecting is off and nothing was connected", () => {
    setMcp({ enabled: true, connect_apps: false, personal_tokens: true });
    renderPage();
    expect(screen.queryByRole("heading", { name: "Connected apps" })).not.toBeInTheDocument();
  });

  it("keeps listing earlier apps when connecting is turned off, and says so", () => {
    setMcp({ enabled: true, connect_apps: false, personal_tokens: true });
    useConnectedAppsMock.mockReturnValue({
      data: {
        apps: [
          {
            id: 1,
            client_name: "Claude Code",
            client_kind: "known",
            client_host: "claude.ai",
            redirect_host: "loopback",
            access: "read_only",
            created_at: new Date().toISOString(),
            last_used_at: null,
            expires_at: new Date(Date.now() + 86_400_000).toISOString(),
            revoked_at: null,
            revoked_reason: null,
            status: "ended",
            ended_reason: "oauth_disabled",
          },
        ],
      },
      isLoading: false,
      error: null,
    });
    renderPage();
    // The page-level note, and the row's reason (the server reports the app as paused).
    expect(screen.getByText(/so these apps can't reach it right now/)).toBeInTheDocument();
    expect(screen.getByText("Connecting apps is turned off on this server")).toBeInTheDocument();
    expect(screen.getByText("Claude Code")).toBeInTheDocument();
  });

  it("tells an admin how to cut another user's apps", () => {
    setMcp({ enabled: true, connect_apps: true, personal_tokens: true }, true);
    renderPage();
    expect(screen.getByText(/disable their account and enable it again/)).toBeInTheDocument();
  });

  it("explains refused personal tokens, points to SSO and disables Create", () => {
    setMcp({ enabled: true, connect_apps: true, personal_tokens: false });
    renderPage();
    expect(screen.getByText("Personal tokens are turned off for your account")).toBeInTheDocument();
    expect(screen.getByText(/They are kept and work again/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Connect with SSO" })).toHaveAttribute(
      "href",
      expect.stringContaining("mcp-setup"),
    );
    expect(screen.getByRole("button", { name: /Create token/ })).toBeDisabled();
  });

  it("points to the administrator when personal tokens are refused and connecting is off", () => {
    setMcp({ enabled: true, connect_apps: false, personal_tokens: false });
    renderPage();
    expect(screen.getByText("Ask your administrator if you need MCP access.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Connect with SSO" })).not.toBeInTheDocument();
  });

  it("shows a kept token as Turned off when personal tokens are refused", () => {
    useMyTokensMock.mockReturnValue({
      data: {
        tokens: [
          {
            id: 1,
            name: "ci-token",
            created_at: "2026-01-01T00:00:00Z",
            last_used_at: null,
            revoked_at: null,
            is_read_only: true,
            max_read_bytes: 1024,
          },
        ],
        used: 1,
        limit: 5,
      },
      isLoading: false,
      error: null,
    });
    setMcp({ enabled: true, connect_apps: true, personal_tokens: false });
    renderPage();
    expect(screen.getByText("Turned off")).toBeInTheDocument();
    expect(screen.queryByText("Active")).not.toBeInTheDocument();
  });

  it.each([
    [
      { connect_apps: true, personal_tokens: true },
      "Let AI apps such as Claude Code or Cursor work with your files through this server's /mcp address. " +
        "Connect an app by approving it in the browser, or create a personal token for an app or script that can't sign in.",
    ],
    [
      { connect_apps: true, personal_tokens: false },
      "Let AI apps such as Claude Code or Cursor work with your files through this server's /mcp address. " +
        "Connect an app by approving it in the browser.",
    ],
    [
      { connect_apps: false, personal_tokens: true },
      "Use these tokens to authorize AI agents (Claude Desktop, Cursor, etc.) at the /mcp endpoint. " +
        "They do not grant access to the web API — that uses your session cookie.",
    ],
  ])("introduces the page for %o", (mcp, intro) => {
    setMcp({ enabled: true, ...mcp });
    renderPage();
    expect(screen.getByText("/mcp").parentElement?.textContent).toBe(intro);
  });

  it("tells same-named apps apart in the disconnect dialog", async () => {
    const created = new Date(Date.now() - 3_600_000).toISOString();
    setMcp({ enabled: true, connect_apps: true, personal_tokens: true });
    useConnectedAppsMock.mockReturnValue({
      data: {
        apps: [
          {
            id: 1,
            client_name: "Claude Code",
            client_kind: "known",
            client_host: "claude.ai",
            redirect_host: "loopback",
            access: "read_write",
            created_at: created,
            last_used_at: null,
            expires_at: new Date(Date.now() + 86_400_000).toISOString(),
            revoked_at: null,
            revoked_reason: null,
            status: "active",
            ended_reason: null,
          },
        ],
      },
      isLoading: false,
      error: null,
    });
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Disconnect Claude Code" }));
    const message = await screen.findByText(/This connection loses access right away/);
    expect(message.textContent).toBe(
      `Disconnect Claude Code, connected ${formatLocaleDateTime(created)} with read & write access? ` +
        "This connection loses access right away. To use it again, connect it again from the app.",
    );
  });

  it("shows no banner when personal tokens work", () => {
    setMcp({ enabled: true, connect_apps: true, personal_tokens: true });
    renderPage();
    expect(screen.queryByText("Personal tokens are turned off for your account")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create token/ })).toBeEnabled();
  });
});
