import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MantineProvider } from "@mantine/core";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { ApiError } from "@/utils/apiError";
import { readConsentRequest, clearConsentRequest } from "@/features/oauth/consentRequest";
import type { MeResponse, OAuthRequestInfo } from "@/types/api";

const useMeMock = vi.fn();
const useOAuthRequestMock = vi.fn();
const decisionMutate = vi.fn();
const useOAuthDecisionMock = vi.fn();
const logoutMutate = vi.fn();

vi.mock("@/features/auth/hooks/useMe", () => ({ useMe: () => useMeMock() }));
vi.mock("@/features/auth/hooks/useLogout", () => ({
  useLogout: () => ({ mutate: logoutMutate, isPending: false }),
}));
const ssoAvailable = { value: true };
vi.mock("@/hooks/useAppInfo", () => ({
  useAppInfo: () => ({
    data: {
      app_name: "Another S3 Manager",
      auth: {
        oidc_enabled: true,
        oidc_available: ssoAvailable.value,
        oidc_display_name: "Keycloak",
        local_login: "admins",
      },
    },
  }),
}));
const sessionBlocked = { value: false };
vi.mock("@/features/auth/hooks/useSessionIdentity", () => ({
  useSessionIdentity: () => ({ blocked: sessionBlocked.value }),
}));
vi.mock("@/features/oauth/hooks/useOAuthRequest", () => ({
  useOAuthRequest: (...args: unknown[]) => useOAuthRequestMock(...args),
}));
vi.mock("@/features/oauth/hooks/useOAuthDecision", () => ({
  useOAuthDecision: () => useOAuthDecisionMock(),
}));
vi.mock("@/components/CubeLogo/CubeLogo", () => ({ CubeLogo: () => null }));

import { OAuthConsentPage } from "@/pages/OAuth/OAuthConsentPage";

const REQUEST_ID = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde";

function me(overrides: Partial<MeResponse> = {}) {
  return {
    data: {
      username: "kits",
      is_admin: false,
      auth_source: "local",
      must_change_password: false,
      mcp: { enabled: true, connect_apps: true, personal_tokens: true },
      ...overrides,
    } as MeResponse,
    isPending: false,
    isSuccess: true,
    error: null,
    refetch: vi.fn(),
  };
}

function info(overrides: Partial<OAuthRequestInfo> = {}): OAuthRequestInfo {
  return {
    client_name: "Claude Code",
    client_kind: "known",
    client_id: null,
    client_host: "claude.ai",
    redirect_host: "loopback",
    account: { username: "kits", roles: 3, is_admin: false },
    access_days: 7,
    needs_recent_sign_in: false,
    allowed: true,
    refusal: null,
    ...overrides,
  };
}

function requestState(state: Record<string, unknown>) {
  useOAuthRequestMock.mockReturnValue({
    data: undefined,
    error: null,
    isPending: false,
    refetch: vi.fn(),
    ...state,
  });
}

function LoginProbe() {
  const location = useLocation();
  return (
    <div data-testid="login">
      {(location.state as { from?: string } | null)?.from}
    </div>
  );
}

function renderPage(entry = `/oauth/consent#request=${REQUEST_ID}`) {
  return render(
    <MantineProvider>
      <MemoryRouter initialEntries={[entry]}>
        <Routes>
          <Route path="/oauth/consent" element={<OAuthConsentPage />} />
          <Route path="/login" element={<LoginProbe />} />
        </Routes>
      </MemoryRouter>
    </MantineProvider>,
  );
}

const originalLocation = window.location;
const assign = vi.fn();

beforeEach(() => {
  clearConsentRequest();
  ssoAvailable.value = true;
  sessionBlocked.value = false;
  useMeMock.mockReturnValue(me());
  requestState({ data: info() });
  decisionMutate.mockReset();
  logoutMutate.mockReset();
  useOAuthDecisionMock.mockReturnValue({
    mutate: decisionMutate,
    isPending: false,
    error: null,
    variables: undefined,
  });
  assign.mockReset();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...originalLocation, assign },
  });
});

afterEach(() => {
  Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
});

describe("OAuthConsentPage", () => {
  it("shows the app, where access goes and the account", () => {
    renderPage();
    expect(screen.getByRole("heading", { name: "Connect Claude Code?" })).toBeInTheDocument();
    expect(screen.getByText("Known app: claude.ai")).toBeInTheDocument();
    expect(screen.getByText("an app on this computer")).toBeInTheDocument();
    expect(screen.getByText("kits")).toBeInTheDocument();
    expect(screen.getByText(/3 roles/)).toBeInTheDocument();
    expect(screen.getByText(/lasts 7 days, until/)).toBeInTheDocument();
  });

  it("keeps the request from the fragment for the sign-in round trip", () => {
    renderPage();
    expect(readConsentRequest()).toBe(REQUEST_ID);
    expect(useOAuthRequestMock).toHaveBeenCalledWith(REQUEST_ID, true);
  });

  it("restores the request after sign-in, when the fragment is gone", () => {
    renderPage();
    renderPage("/oauth/consent");
    expect(useOAuthRequestMock).toHaveBeenLastCalledWith(REQUEST_ID, true);
  });

  it("always shows the write box, unticked, and approves read-only by default", async () => {
    renderPage();
    const box = screen.getByRole("checkbox", { name: "Allow this app to change and delete files" });
    expect(box).not.toBeChecked();
    await userEvent.click(screen.getByRole("button", { name: "Allow" }));
    expect(decisionMutate).toHaveBeenCalledWith(
      { approve: true, allow_write: false },
      expect.anything(),
    );
  });

  it("sends write access only when ticked and opens the app's return address", async () => {
    decisionMutate.mockImplementation((_payload, options) =>
      options.onSuccess({ redirect: "http://127.0.0.1:33418/callback?code=c&state=s" }),
    );
    renderPage();
    await userEvent.click(screen.getByRole("checkbox", { name: "Allow this app to change and delete files" }));
    await userEvent.click(screen.getByRole("button", { name: "Allow" }));
    expect(decisionMutate).toHaveBeenCalledWith({ approve: true, allow_write: true }, expect.anything());
    expect(assign).toHaveBeenCalledWith("http://127.0.0.1:33418/callback?code=c&state=s");
    expect(readConsentRequest()).toBeNull();
    expect(screen.getByText("Returning you to the app…")).toBeInTheDocument();
  });

  it("denies without write access even when ticked", async () => {
    renderPage();
    await userEvent.click(screen.getByRole("checkbox", { name: "Allow this app to change and delete files" }));
    await userEvent.click(screen.getByRole("button", { name: "Deny" }));
    expect(decisionMutate).toHaveBeenCalledWith({ approve: false, allow_write: false }, expect.anything());
  });

  it("labels an unknown app with the address it claims and a website destination by host", () => {
    requestState({
      data: info({
        client_kind: "unknown",
        client_id: "https://tool.example.org/client",
        client_host: "tool.example.org",
        redirect_host: "tool.example.org",
      }),
    });
    renderPage();
    expect(screen.getByText("Unknown app, says it is https://tool.example.org/client")).toBeInTheDocument();
    expect(screen.getByText("tool.example.org")).toBeInTheDocument();
  });

  it("shows a private-scheme destination by its scheme", () => {
    requestState({ data: info({ client_kind: "configured", client_name: "Cursor", redirect_host: "cursor://" }) });
    renderPage();
    expect(
      screen.getByText("the app on this computer that opens cursor:// links"),
    ).toBeInTheDocument();
  });

  it("labels an app the administrator added", () => {
    requestState({ data: info({ client_kind: "configured", client_host: "adm_cursor", client_name: "Cursor" }) });
    renderPage();
    expect(screen.getByText("Added by your administrator")).toBeInTheDocument();
  });

  it("warns an admin and an account without roles", () => {
    requestState({ data: info({ account: { username: "root", roles: 0, is_admin: true } }) });
    renderPage();
    expect(screen.getByText("This app will get access to every bucket you can see as an admin.")).toBeInTheDocument();
    expect(screen.getByText("You have no storage roles yet, so this app will see nothing.")).toBeInTheDocument();
  });

  it("asks an old SSO session to confirm it's you through SSO", async () => {
    useMeMock.mockReturnValue(me({ auth_source: "oidc", session_amr: "oidc" }));
    requestState({ data: info({ needs_recent_sign_in: true }) });
    renderPage();
    expect(screen.queryByRole("button", { name: "Allow" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Confirm it's you" }));
    expect(assign).toHaveBeenCalledWith(
      "/api/auth/oidc/login?return_to=%2Foauth%2Fconsent",
    );
  });

  it("signs a password session out to confirm it's you, even for an SSO account", async () => {
    // The break-glass admin signed in with a password while SSO is down.
    useMeMock.mockReturnValue(me({ auth_source: "oidc", session_amr: "pwd", is_admin: true }));
    requestState({ data: info({ needs_recent_sign_in: true }) });
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Confirm it's you" }));
    expect(logoutMutate).toHaveBeenCalled();
    expect(assign).not.toHaveBeenCalled();
  });

  it("says SSO is unavailable instead of signing an SSO session out", async () => {
    ssoAvailable.value = false;
    useMeMock.mockReturnValue(me({ auth_source: "oidc", session_amr: "oidc" }));
    requestState({ data: info({ needs_recent_sign_in: true }) });
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Confirm it's you" }));
    expect(screen.getByText(/Single sign-on is unavailable right now/)).toBeInTheDocument();
    expect(logoutMutate).not.toHaveBeenCalled();
    expect(assign).not.toHaveBeenCalled();
  });

  it("offers Not you? and returns to the consent page after signing in", async () => {
    logoutMutate.mockImplementation((_v, options) => options.onSettled());
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Not you? Sign out and continue" }));
    expect(logoutMutate).toHaveBeenCalled();
    expect(screen.getByTestId("login")).toHaveTextContent("/oauth/consent");
  });

  it("sends a signed-out visitor to sign in and back", () => {
    useMeMock.mockReturnValue({ data: undefined, isPending: false, isSuccess: false, error: new ApiError(401, "Unauthorized", {}) });
    renderPage();
    expect(screen.getByTestId("login")).toHaveTextContent("/oauth/consent");
    expect(readConsentRequest()).toBe(REQUEST_ID);
  });

  it("shows a visible wait while loading", () => {
    requestState({ isPending: true });
    renderPage();
    expect(screen.getByText("Loading the request…")).toBeInTheDocument();
  });

  it("explains a missing request", () => {
    renderPage("/oauth/consent");
    expect(screen.getByText("This request expired")).toBeInTheDocument();
    expect(screen.getByText("Start again from your app.")).toBeInTheDocument();
  });

  it.each([
    ["OAUTH_REQUEST_EXPIRED", 410, "This request expired"],
    ["OAUTH_REQUEST_DECIDED", 409, "This request was already answered"],
    ["OAUTH_OTHER_BROWSER", 403, "Open this from the app on this device"],
    ["BUSY", 503, "Too many sign-ins are in progress"],
  ])("explains %s", (code, status, title) => {
    requestState({ error: new ApiError(status, "x", { detail: { code, message: "" } }) });
    renderPage();
    expect(screen.getByText(title)).toBeInTheDocument();
  });

  it("explains that connecting is turned off", () => {
    requestState({ error: new ApiError(404, "Not Found", { detail: "Not found" }) });
    renderPage();
    expect(screen.getByText("Connecting apps is turned off on this server")).toBeInTheDocument();
  });

  it("explains that MCP is turned off, before asking the server", () => {
    useMeMock.mockReturnValue(me({ mcp: { enabled: false, connect_apps: false, personal_tokens: true } }));
    renderPage();
    expect(screen.getByText("MCP is turned off on this server")).toBeInTheDocument();
    expect(useOAuthRequestMock).toHaveBeenCalledWith(REQUEST_ID, false);
  });

  it("sends a required password change to the password page and back, or signs out", () => {
    useMeMock.mockReturnValue(me({ must_change_password: true }));
    renderPage();
    expect(screen.getByRole("button", { name: "Sign out and continue" })).toBeInTheDocument();
    expect(screen.getByText("Change your password first")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Change password" })).toHaveAttribute(
      "href",
      "/change-password?return_to=%2Foauth%2Fconsent",
    );
  });

  it.each([
    ["PASSWORD_SIGN_IN_NOT_ALLOWED", /after signing in with a password/],
    ["ADMIN_NOT_ALLOWED", /Admin accounts can't connect apps/],
    ["GRANT_LIMIT", /limit of connected apps/],
    ["CLIENT_NOT_ALLOWED", /no longer allowed to connect/],
  ])("says why the account may not connect (%s) and the way out", (refusal, text) => {
    requestState({ data: info({ allowed: false, refusal: refusal as OAuthRequestInfo["refusal"] }) });
    renderPage();
    expect(screen.getByText("You can't connect this app")).toBeInTheDocument();
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Allow" })).not.toBeInTheDocument();
  });

  it("offers SSO when a password sign-in may not connect", () => {
    requestState({ data: info({ allowed: false, refusal: "PASSWORD_SIGN_IN_NOT_ALLOWED" }) });
    renderPage();
    expect(screen.getByRole("link", { name: "Sign in with Keycloak" })).toHaveAttribute(
      "href",
      "/api/auth/oidc/login?return_to=%2Foauth%2Fconsent",
    );
  });

  it("shows a refusal that arrives with the decision", async () => {
    decisionMutate.mockImplementation((_payload, options) =>
      options.onError(
        new ApiError(409, "Conflict", { detail: { code: "OAUTH_GRANT_LIMIT", message: "", reason: "GRANT_LIMIT" } }),
      ),
    );
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Allow" }));
    expect(screen.getByText(/limit of connected apps/)).toBeInTheDocument();
  });

  it("keeps the request on a busy decision so the person can try again", async () => {
    useOAuthDecisionMock.mockReturnValue({
      mutate: decisionMutate,
      isPending: false,
      error: new ApiError(503, "Busy", { detail: { code: "BUSY", message: "" } }),
      variables: { approve: true, allow_write: false },
    });
    renderPage();
    expect(screen.getByText("Too many sign-ins are in progress. Wait a minute, then try again.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Allow" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();
  });

  it("reloads the account when a password change is required mid-consent", async () => {
    const state = me();
    useMeMock.mockReturnValue(state);
    decisionMutate.mockImplementation((_payload, options) =>
      options.onError(
        new ApiError(403, "Forbidden", { detail: { code: "PASSWORD_CHANGE_REQUIRED", message: "Change it" } }),
      ),
    );
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Allow" }));
    expect(state.refetch).toHaveBeenCalled();
  });

  it("says the sign-in changed in another tab", () => {
    useOAuthDecisionMock.mockReturnValue({
      mutate: decisionMutate,
      isPending: false,
      error: new Error("Session changed"),
      variables: { approve: true, allow_write: false },
    });
    renderPage();
    expect(screen.getByText("Your sign-in changed in another tab. Reload this page.")).toBeInTheDocument();
  });

  it("waits while another tab switches accounts", () => {
    sessionBlocked.value = true;
    renderPage();
    expect(screen.getByText("Checking your sign-in…")).toBeInTheDocument();
  });

  it("quotes an unknown app's claimed name and leads with the warning", () => {
    requestState({
      data: info({ client_kind: "unknown", client_id: "https://tool.example.org/c", client_host: "tool.example.org" }),
    });
    renderPage();
    expect(screen.getByRole("heading", { name: "Connect “Claude Code”?" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Unknown app, says it is https://tool.example.org/c");
  });

  it("shows a final state that arrives with the decision", async () => {
    decisionMutate.mockImplementation((_payload, options) =>
      options.onError(new ApiError(410, "Gone", { detail: { code: "OAUTH_REQUEST_EXPIRED", message: "" } })),
    );
    renderPage();
    await userEvent.click(screen.getByRole("button", { name: "Allow" }));
    expect(screen.getByText("This request expired")).toBeInTheDocument();
  });

  it("never says grant, CIMD or PKCE", () => {
    renderPage();
    expect(document.body.textContent ?? "").not.toMatch(/grant|CIMD|PKCE|OAuth/i);
  });
});
