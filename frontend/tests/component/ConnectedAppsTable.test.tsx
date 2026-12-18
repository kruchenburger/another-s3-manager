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
    status: "active",
    ended_reason: null,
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

  it("shows a paused app with its expiry and keeps Disconnect", async () => {
    const onDisconnect = renderTable([app({ status: "paused", ended_reason: "oauth_disabled" })]);
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText("Paused")).toBeInTheDocument();
    expect(within(row).getByText("Connecting apps is turned off on this server")).toBeInTheDocument();
    expect(within(row).getByText("in 5 days")).toBeInTheDocument();
    await userEvent.click(within(row).getByRole("button", { name: "Disconnect Claude Code" }));
    expect(onDisconnect).toHaveBeenCalledWith(expect.objectContaining({ id: 1 }));
  });

  it("shows the server's state: why an app ended, no expiry and no Disconnect for it", () => {
    renderTable([
      app({ status: "ended", ended_reason: "local_login" }),
      app({ id: 3, client_name: "Old", status: "expired" }),
    ]);
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0]).getByText("Ended")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Password sign-in is no longer allowed for your account")).toBeInTheDocument();
    expect(within(rows[0]).getByText("—")).toBeInTheDocument();
    expect(within(rows[0]).queryByText("in 5 days")).not.toBeInTheDocument();
    expect(within(rows[1]).getByText("Expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Disconnect/ })).not.toBeInTheDocument();
  });

  it("trusts the server over the stored expiry (a lowered limit or a policy change)", () => {
    renderTable([app({ status: "ended", ended_reason: "session_epoch" })]);
    expect(screen.queryByText("Active")).not.toBeInTheDocument();
    expect(screen.getByText("All your sessions were ended")).toBeInTheDocument();
  });

  it("shows a stored revocation reason", () => {
    renderTable([
      app({ status: "ended", revoked_at: new Date().toISOString(), revoked_reason: "disconnected", ended_reason: "disconnected" }),
    ]);
    expect(screen.getByText("You disconnected it")).toBeInTheDocument();
  });

  it("falls back to a plain reason for an unknown one", () => {
    renderTable([app({ status: "ended", ended_reason: "something_new" })]);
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
