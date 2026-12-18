import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MantineProvider } from "@mantine/core";
import { ConnectedAppsTable } from "@/components/ConnectedApps/ConnectedAppsTable";
import { formatLocaleDateTime } from "@/utils/formatDate";
import type { ConnectedApp } from "@/types/api";

const DAY = 86_400_000;
const EXPIRES_AT = new Date(Date.now() + 6 * DAY).toISOString();
// Testing Library collapses the narrow no-break space some locales put before AM/PM.
const EXPIRES_TEXT = formatLocaleDateTime(EXPIRES_AT).replace(/\s+/g, " ");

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
    expires_at: EXPIRES_AT,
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

/** Report every media query that asks for a narrow screen as matching. */
function narrowScreen() {
  const original = window.matchMedia;
  vi.spyOn(window, "matchMedia").mockImplementation((query) => ({
    ...original(query),
    matches: query.startsWith("not all and (min-width"),
  }));
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ConnectedAppsTable", () => {
  it("shows name, label, destination, access, expiry and status", () => {
    renderTable([app()]);
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText("Claude Code")).toBeInTheDocument();
    expect(within(row).getByText("Known app: claude.ai")).toBeInTheDocument();
    expect(within(row).getByText("an app on this computer")).toBeInTheDocument();
    expect(within(row).getByText("Read only")).toBeInTheDocument();
    expect(within(row).getByText(EXPIRES_TEXT)).toBeInTheDocument();
    expect(within(row).getByText("Active")).toBeInTheDocument();
  });

  it("keeps the server's order", () => {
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
    const button = screen.getByRole("button", { name: "Disconnect Claude Code" });
    // Text, not an icon, and outside the hover-reveal wrapper.
    expect(button).toHaveTextContent("Disconnect");
    expect(button.closest('[class*="actions"]')).toBeNull();
    await userEvent.click(button);
    expect(onDisconnect).toHaveBeenCalledWith(expect.objectContaining({ id: 1 }));
  });

  it("names a private-scheme destination by its scheme, never by the app", () => {
    renderTable([
      app({ redirect_host: "cursor://" }),
      // Stored before 1.8.0 final: shown as it was.
      app({ id: 2, redirect_host: "anysphere.cursor-mcp" }),
    ]);
    expect(
      screen.getByText("the app on this computer that opens cursor:// links"),
    ).toBeInTheDocument();
    expect(screen.getByText("anysphere.cursor-mcp")).toBeInTheDocument();
  });

  it("stacks every field and the action on a narrow screen", async () => {
    narrowScreen();
    const onDisconnect = renderTable([
      app(),
      app({ id: 2, client_name: "Old", status: "ended", ended_reason: "disconnected" }),
    ]);
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    const [record, ended] = screen.getAllByRole("listitem");
    for (const text of [
      "Claude Code",
      "Known app: claude.ai",
      "Access goes to",
      "an app on this computer",
      "Access",
      "Read only",
      "Connected",
      "1 day ago",
      "Last used",
      "1 minute ago",
      "Expires",
      EXPIRES_TEXT,
      "Status",
      "Active",
    ]) {
      expect(within(record).getByText(text)).toBeInTheDocument();
    }
    await userEvent.click(within(record).getByRole("button", { name: "Disconnect Claude Code" }));
    expect(onDisconnect).toHaveBeenCalledWith(expect.objectContaining({ id: 1 }));
    expect(within(ended).getByText("You disconnected it")).toBeInTheDocument();
    expect(within(ended).queryByRole("button")).not.toBeInTheDocument();
  });

  it("shows a paused app with its expiry and keeps Disconnect", async () => {
    const onDisconnect = renderTable([app({ status: "paused", ended_reason: "oauth_disabled" })]);
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText("Paused")).toBeInTheDocument();
    expect(within(row).getByText("Connecting apps is turned off on this server")).toBeInTheDocument();
    expect(within(row).getByText(EXPIRES_TEXT)).toBeInTheDocument();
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
    expect(within(rows[0]).queryByText(EXPIRES_TEXT)).not.toBeInTheDocument();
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
