import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { SsoLinkSection } from "@/components/Admin/SsoLinkSection";
import { parseLinkDays } from "@/components/Admin/SsoLinkModal";
import {
  createSsoLink,
  deleteSsoLink,
  getSsoLinkPreview,
  listSsoLinkCandidates,
} from "@/features/admin/api/adminApi";
import { ApiError } from "@/utils/apiError";
import type {
  AdminUser,
  SsoLink,
  SsoLinkCandidate,
  SsoLinkPreview,
} from "@/types/api";

vi.mock("@/features/admin/api/adminApi", () => ({
  getSsoLinkPreview: vi.fn(),
  listSsoLinkCandidates: vi.fn(),
  createSsoLink: vi.fn(),
  deleteSsoLink: vi.fn(),
  listUsers: vi.fn(),
}));

vi.mock("@/features/auth/hooks/usePasswordPolicy", () => ({
  usePasswordPolicy: () => ({
    data: {
      password_min_length: 8,
      password_min_uppercase: 0,
      password_min_lowercase: 0,
      password_min_digits: 1,
      password_min_special: 0,
    },
    isError: false,
  }),
}));

const navigateMock = vi.fn();
vi.mock("react-router-dom", async () => {
  const actual =
    await vi.importActual<typeof import("react-router-dom")>(
      "react-router-dom",
    );
  return { ...actual, useNavigate: () => navigateMock };
});

function makePreview(over: Partial<SsoLinkPreview> = {}): SsoLinkPreview {
  return {
    user_id: 3,
    username: "kits",
    is_admin: false,
    is_disabled: false,
    must_change_password: false,
    sso_link: { state: "none" },
    mode: "initial",
    sso_configured: true,
    email_linking: true,
    local_login: "all",
    active_pats: 2,
    actions: ["merge", "pending"],
    confirm: {
      pending: "c-pending",
      cancel: "c-cancel",
      remove: "c-remove",
      unlink: "c-unlink",
    },
    pending_unavailable_reason: null,
    unlink_unavailable_reason: null,
    ...over,
  };
}

function makeCandidate(over: Partial<SsoLinkCandidate> = {}): SsoLinkCandidate {
  return {
    id: 7,
    username: "kits-gojet-app",
    created_at: "2026-12-01T10:00:00Z",
    subject: "kc-subject-7",
    email: "kits@example.com",
    last_login_at: "2026-12-10T10:00:00Z",
    is_disabled: false,
    active_pats: 1,
    roles: ["A"],
    is_admin: false,
    confirm: "c-merge-7",
    ...over,
  };
}

function makeUser(link: SsoLink, over: Partial<AdminUser> = {}) {
  return {
    id: 3,
    username: "kits",
    is_admin: false,
    allowed_roles: [],
    missing_roles: [],
    auth_source: "local" as const,
    is_disabled: false,
    ...over,
    sso_link: link,
  };
}

function renderSection(
  link: SsoLink,
  preview: SsoLinkPreview,
  { currentUsername = "admin", user = {} as Partial<AdminUser> } = {},
) {
  vi.mocked(getSsoLinkPreview).mockResolvedValue(preview);
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MantineProvider env="test">
        <MemoryRouter>
          <SsoLinkSection
            user={makeUser(link, user)}
            currentUsername={currentUsername}
          />
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
  return qc;
}

beforeEach(() => {
  vi.mocked(getSsoLinkPreview).mockReset();
  vi.mocked(listSsoLinkCandidates).mockReset();
  vi.mocked(createSsoLink).mockReset();
  vi.mocked(deleteSsoLink).mockReset();
  navigateMock.mockReset();
});

describe("Sign-in section per state", () => {
  it("shows a cancelled pending link and offers to cancel and re-link", async () => {
    const link: SsoLink = {
      state: "pending_invalidated",
      email: "kits@example.com",
      expires_at: "2026-12-20T10:00:00Z",
    };
    renderSection(
      link,
      makePreview({ sso_link: link, actions: ["cancel", "merge", "pending"] }),
    );
    expect(
      screen.getByText("Cancelled by a password change or account change"),
    ).toBeInTheDocument();
    expect(screen.getByText("kits@example.com")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Cancel pending link" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Link SSO identity" })).toBeInTheDocument();
  });

  it("shows subject and provider of a linked account and the waiting note", async () => {
    const link: SsoLink = {
      state: "linked",
      issuer_host: "idp.example",
      subject: "kc-123",
      last_login_at: null,
    };
    renderSection(link, makePreview({ sso_link: link, actions: ["unlink"] }), {
      user: { auth_source: "oidc", sso_waiting_first_login: true },
    });
    expect(screen.getByText("Linked to SSO")).toBeInTheDocument();
    expect(screen.getByText("kc-123")).toBeInTheDocument();
    expect(screen.getByText("idp.example")).toBeInTheDocument();
    expect(
      screen.getByText("Waiting for the first SSO sign-in to apply access"),
    ).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Unlink SSO" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Link SSO identity" })).toBeNull();
  });

  it("hides Link when SSO is not configured but keeps Remove for a retained row", async () => {
    const link: SsoLink = {
      state: "retained",
      issuer_host: "idp.example",
      subject: "kc-9",
    };
    renderSection(
      link,
      makePreview({ sso_link: link, actions: ["remove"], sso_configured: false }),
    );
    expect(await screen.findByRole("button", { name: "Remove SSO link" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Link SSO identity" })).toBeNull();
  });

  it("hides Link for a none account when SSO is not configured", async () => {
    renderSection(
      { state: "none" },
      makePreview({
        sso_configured: false,
        actions: ["merge"],
        pending_unavailable_reason: "SSO_NOT_CONFIGURED",
      }),
    );
    expect(await screen.findByText("No SSO link")).toBeInTheDocument();
    await waitFor(() => expect(getSsoLinkPreview).toHaveBeenCalled());
    expect(screen.queryByRole("button", { name: "Link SSO identity" })).toBeNull();
  });
});

async function openLinkModal() {
  fireEvent.click(await screen.findByRole("button", { name: "Link SSO identity" }));
  return screen.findByRole("dialog");
}

describe("Link SSO identity modal", () => {
  it.each([
    ["EMAIL_LINKING_OFF", "The operator has to turn on auth.oidc.email_linking first (see docs)"],
    ["ADMIN_NEEDS_MERGE", "Administrators can only be linked by merging"],
  ] as const)("disables the pending tab with the reason (%s)", async (reason, text) => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: false,
      candidates: [],
    });
    renderSection(
      { state: "none" },
      makePreview({ actions: ["merge"], pending_unavailable_reason: reason }),
    );
    const dialog = await openLinkModal();
    expect(
      within(dialog).getByRole("tab", { name: "Wait for first SSO sign-in" }),
    ).toBeDisabled();
    expect(within(dialog).getByText(text, { exact: false })).toBeInTheDocument();
  });

  it("lists candidates, blocks disabled ones and says when the list is truncated", async () => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: true,
      candidates: [
        makeCandidate(),
        makeCandidate({ id: 8, username: "old-kits", subject: "kc-subject-8", is_disabled: true, confirm: "c8" }),
      ],
    });
    renderSection({ state: "none" }, makePreview());
    const dialog = await openLinkModal();
    expect(
      within(dialog).getByText(/Check the SSO account's subject in your identity provider/),
    ).toBeInTheDocument();
    expect(await within(dialog).findByText("kc-subject-7", { exact: false })).toBeInTheDocument();
    expect(within(dialog).getByText(/500 most recent/)).toBeInTheDocument();
    expect(within(dialog).getByText("Enable this account to merge it")).toBeInTheDocument();
    expect(within(dialog).getByRole("radio", { name: /old-kits/ })).toBeDisabled();

    fireEvent.change(within(dialog).getByLabelText("Filter by username"), {
      target: { value: "old" },
    });
    expect(within(dialog).queryByRole("radio", { name: /kits-gojet-app/ })).toBeNull();
  });

  it("offers day presets with 7 selected and bounds the custom value", async () => {
    renderSection({ state: "none" }, makePreview());
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: false,
      candidates: [],
    });
    const dialog = await openLinkModal();
    fireEvent.click(within(dialog).getByRole("tab", { name: "Wait for first SSO sign-in" }));
    for (const label of ["1 day", "7 days", "14 days", "30 days", "Custom"]) {
      expect(within(dialog).getByLabelText(label)).toBeInTheDocument();
    }
    expect(within(dialog).getByLabelText("7 days")).toBeChecked();
    expect(
      within(dialog).getByText(/If this person has already signed in with SSO, cancel this/),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/MCP tokens that exist when they first sign in/)).toBeInTheDocument();

    const cont = within(dialog).getByRole("button", { name: "Continue" });
    expect(cont).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/Verified email/), {
      target: { value: "kits@example.com" },
    });
    expect(cont).toBeEnabled();

    fireEvent.click(within(dialog).getByLabelText("Custom"));
    const days = within(dialog).getByLabelText("Days");
    fireEvent.change(days, { target: { value: "181" } });
    expect(cont).toBeDisabled();
    fireEvent.change(days, { target: { value: "180" } });
    expect(cont).toBeEnabled();
  });

  it("parses whole days within 1–180 only", () => {
    expect(parseLinkDays("7")).toBe(7);
    expect(parseLinkDays(1)).toBe(1);
    expect(parseLinkDays(180)).toBe(180);
    expect(parseLinkDays(0)).toBeNull();
    expect(parseLinkDays(181)).toBeNull();
    expect(parseLinkDays("2.5")).toBeNull();
    expect(parseLinkDays("")).toBeNull();
  });

  it("sends a pending link with email, days and the preview token", async () => {
    vi.mocked(createSsoLink).mockResolvedValue({
      user: makeUser({ state: "pending" }),
      removed: null,
      revoked_tokens: 0,
    });
    renderSection({ state: "none" }, makePreview({ actions: ["pending"] }));
    const dialog = await openLinkModal();
    fireEvent.change(within(dialog).getByLabelText(/Verified email/), {
      target: { value: "kits@example.com" },
    });
    fireEvent.click(within(dialog).getByLabelText("14 days"));
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
    const confirm = await screen.findByRole("dialog", { name: "Wait for first SSO sign-in" });
    expect(within(confirm).getByText(/verified email kits@example.com/)).toBeInTheDocument();
    fireEvent.click(within(confirm).getByRole("button", { name: "Create pending link" }));
    await waitFor(() =>
      expect(createSsoLink).toHaveBeenCalledWith(3, {
        mode: "pending",
        email: "kits@example.com",
        days: 14,
        confirm: "c-pending",
      }),
    );
  });
});

async function pickCandidateAndContinue() {
  const dialog = await openLinkModal();
  fireEvent.click(await within(dialog).findByRole("radio", { name: /kits-gojet-app/ }));
  fireEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
  return screen.findByRole("dialog", { name: "Merge SSO account" });
}

describe("Merge confirmation", () => {
  it("requires an admin target's actor to type the source username", async () => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: false,
      candidates: [makeCandidate()],
    });
    vi.mocked(createSsoLink).mockResolvedValue({
      user: makeUser({ state: "linked" }),
      removed: "kits-gojet-app",
      revoked_tokens: 1,
    });
    renderSection(
      { state: "none" },
      makePreview({
        is_admin: true,
        actions: ["merge"],
        pending_unavailable_reason: "ADMIN_NEEDS_MERGE",
      }),
    );
    const confirm = await pickCandidateAndContinue();
    const button = within(confirm).getByRole("button", { name: "Merge" });
    expect(button).toBeDisabled();
    const field = within(confirm).getByLabelText("Type kits-gojet-app to confirm");
    fireEvent.change(field, { target: { value: "kits-gojet" } });
    expect(button).toBeDisabled();
    fireEvent.change(field, { target: { value: "kits-gojet-app" } });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    await waitFor(() =>
      expect(createSsoLink).toHaveBeenCalledWith(3, {
        mode: "merge",
        source_id: 7,
        confirm: "c-merge-7",
        confirm_username: "kits-gojet-app",
      }),
    );
  });

  it("states sync mode from the candidates response, not the account", async () => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "sync",
      truncated: false,
      candidates: [makeCandidate()],
    });
    renderSection({ state: "none" }, makePreview({ mode: "initial" }));
    const confirm = await pickCandidateAndContinue();
    expect(
      within(confirm).getByText(
        "Access will come from the SSO role mapping at kits's next sign-in. Until then kits's tokens do not work.",
      ),
    ).toBeInTheDocument();
    expect(within(confirm).queryByLabelText(/to confirm/)).toBeNull();
    expect(within(confirm).getByRole("button", { name: "Merge" })).toBeEnabled();
  });

  it("signs the actor out after merging into their own account", async () => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: false,
      candidates: [makeCandidate()],
    });
    vi.mocked(createSsoLink).mockResolvedValue({
      user: makeUser({ state: "linked" }),
      removed: "kits-gojet-app",
      revoked_tokens: 1,
    });
    const qc = renderSection({ state: "none" }, makePreview(), {
      currentUsername: "kits",
    });
    const confirm = await pickCandidateAndContinue();
    expect(within(confirm).getByText(/you will be signed out/)).toBeInTheDocument();
    const clear = vi.spyOn(qc, "clear");
    fireEvent.click(within(confirm).getByRole("button", { name: "Merge" }));
    await waitFor(() =>
      expect(navigateMock).toHaveBeenCalledWith("/login", { replace: true }),
    );
    expect(clear).toHaveBeenCalled();
  });

  it("reloads the details when the state changed underneath", async () => {
    vi.mocked(listSsoLinkCandidates).mockResolvedValue({
      mode: "initial",
      truncated: false,
      candidates: [makeCandidate()],
    });
    vi.mocked(createSsoLink).mockRejectedValue(
      new ApiError(409, "Conflict", {
        detail: { code: "LINK_STATE_CHANGED", message: "stale" },
      }),
    );
    renderSection({ state: "none" }, makePreview());
    const confirm = await pickCandidateAndContinue();
    const callsBefore = vi.mocked(getSsoLinkPreview).mock.calls.length;
    fireEvent.click(within(confirm).getByRole("button", { name: "Merge" }));
    await waitFor(() =>
      expect(vi.mocked(getSsoLinkPreview).mock.calls.length).toBeGreaterThan(
        callsBefore,
      ),
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: "Merge SSO account" })).toBeNull(),
    );
  });
});

describe("Unlink confirmation", () => {
  const link: SsoLink = {
    state: "linked",
    issuer_host: "idp.example",
    subject: "kc-1",
    last_login_at: "2026-12-10T10:00:00Z",
  };

  it("validates the temporary password and sends it with the token", async () => {
    vi.mocked(deleteSsoLink).mockResolvedValue({
      action: "unlink",
      user: makeUser({ state: "none" }),
      revoked_tokens: 2,
    });
    renderSection(
      link,
      makePreview({ sso_link: link, actions: ["unlink"], is_disabled: true }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Unlink SSO" }));
    const confirm = await screen.findByRole("dialog", { name: "Unlink SSO" });
    expect(within(confirm).getByText("kits's 2 MCP tokens will be revoked.")).toBeInTheDocument();
    expect(within(confirm).getByText(/Enable it afterwards to let them sign in/)).toBeInTheDocument();
    expect(
      within(confirm).getByText(
        "The next SSO sign-in of this person creates a new account unless you link it again.",
      ),
    ).toBeInTheDocument();
    const button = within(confirm).getByRole("button", { name: "Unlink SSO" });
    expect(button).toBeDisabled();
    const pwd = within(confirm).getByLabelText(/Temporary password/);
    fireEvent.change(pwd, { target: { value: "short" } });
    expect(button).toBeDisabled();
    fireEvent.change(pwd, { target: { value: "longenough1" } });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    await waitFor(() =>
      expect(deleteSsoLink).toHaveBeenCalledWith(3, {
        confirm: "c-unlink",
        password: "longenough1",
      }),
    );
  });

  it("blocks unlink when local sign-in is off for the account", async () => {
    renderSection(
      link,
      makePreview({
        sso_link: link,
        actions: ["unlink"],
        local_login: "admins",
        unlink_unavailable_reason: "LOCAL_LOGIN_UNAVAILABLE",
      }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Unlink SSO" }));
    const confirm = await screen.findByRole("dialog", { name: "Unlink SSO" });
    expect(
      within(confirm).getByText(/Local sign-in is off for this account \(LOCAL_LOGIN=\s*admins\)/),
    ).toBeInTheDocument();
    expect(within(confirm).getByRole("button", { name: "Unlink SSO" })).toBeDisabled();
  });

  it("cancels a pending link with the cancel token", async () => {
    const pending: SsoLink = {
      state: "pending",
      email: "kits@example.com",
      expires_at: "2026-12-20T10:00:00Z",
    };
    vi.mocked(deleteSsoLink).mockResolvedValue({
      action: "cancel",
      user: makeUser({ state: "none" }),
      revoked_tokens: 0,
    });
    renderSection(pending, makePreview({ sso_link: pending, actions: ["cancel"] }));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel pending link" }));
    const confirm = await screen.findByRole("dialog", { name: "Cancel pending link" });
    expect(within(confirm).getByText(/will be deleted. The account is unchanged./)).toBeInTheDocument();
    fireEvent.click(within(confirm).getByRole("button", { name: "Cancel pending link" }));
    await waitFor(() =>
      expect(deleteSsoLink).toHaveBeenCalledWith(3, { confirm: "c-cancel" }),
    );
  });
});
