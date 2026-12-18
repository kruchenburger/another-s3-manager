import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MantineProvider } from "@mantine/core";
import { ConnectedAppsTable } from "@/components/ConnectedApps/ConnectedAppsTable";
import type { ConnectedApp } from "@/types/api";

const DAY = 86_400_000;

function app(overrides: Partial<ConnectedApp> = {}): ConnectedApp {
  return {
    id: 1,
    client_name: "Claude Code",
    client_kind: "known",
    client_host: "claude.ai",
    redirect_host: "loopback",
    access: "read_only",
    created_at: new Date(Date.now() - DAY).toISOString(),
    last_used_at: new Date(Date.now() - 60_000).toISOString(),
    expires_at: new Date(Date.now() + 6 * DAY).toISOString(),
    revoked_at: null,
    revoked_reason: null,
    ...overrides,
  };
}

function renderTable(apps: ConnectedApp[], onDisconnect = vi.fn(), loading = false) {
  render(
    <MantineProvider>
      <ConnectedAppsTable apps={apps} onDisconnect={onDisconnect} loading={loading} />
    </MantineProvider>,
  );
  return onDisconnect;
}

describe("ConnectedAppsTable", () => {
  it("shows name, label, destination, access, expiry and status", () => {
    renderTable([app()]);
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText("Claude Code")).toBeInTheDocument();
    expect(within(row).getByText("Known app: claude.ai")).toBeInTheDocument();
    expect(within(row).getByText("an app on this computer")).toBeInTheDocument();
    expect(within(row).getByText("Read only")).toBeInTheDocument();
    expect(within(row).getByText("in 5 days")).toBeInTheDocument();
    expect(within(row).getByText("Active")).toBeInTheDocument();
  });

  it("keeps the server's order (newest use first)", () => {
    renderTable([
      app({ id: 2, client_name: "Cursor", client_kind: "configured", client_host: "adm_cursor", access: "read_write" }),
      app({ id: 1 }),
    ]);
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0]).getByText("Cursor")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Added by your administrator")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Read & write")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Claude Code")).toBeInTheDocument();
  });

  it("disconnects an active app", async () => {
    const onDisconnect = renderTable([app()]);
    await userEvent.click(screen.getByRole("button", { name: "Disconnect Claude Code" }));
    expect(onDisconnect).toHaveBeenCalledWith(expect.objectContaining({ id: 1 }));
  });

  it("says why an app ended and offers no Disconnect for it", () => {
    renderTable([
      app({ revoked_at: new Date().toISOString(), revoked_reason: "local_login" }),
      app({ id: 3, client_name: "Old", expires_at: new Date(Date.now() - DAY).toISOString() }),
    ]);
    expect(screen.getByText("Ended")).toBeInTheDocument();
    expect(screen.getByText("Password sign-in is no longer allowed for your account")).toBeInTheDocument();
    expect(screen.getByText("Expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Disconnect/ })).not.toBeInTheDocument();
  });

  it("falls back to a plain reason for an unknown one", () => {
    renderTable([app({ revoked_at: new Date().toISOString(), revoked_reason: "something_new" })]);
    expect(screen.getByText("Ended by the server")).toBeInTheDocument();
  });

  it("shows the empty state with what to do", () => {
    renderTable([]);
    expect(screen.getByText(/No connected apps\. Add this server's MCP address/)).toBeInTheDocument();
  });

  it("shows a visible wait while loading", () => {
    renderTable([], vi.fn(), true);
    expect(screen.getByText("Loading connected apps…")).toBeInTheDocument();
  });
});
