vi.mock("@/features/auth/hooks/useSessionIdentity", () => ({
  useSessionIdentity: () => ({ blocked: false }),
}));
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { LoginPage, cookieDroppedOverHttp } from "@/pages/LoginPage/LoginPage";
import { DOCS_URL, GITHUB_URL } from "@/constants/links";

const useAppInfoMock = vi.fn();
const useMeMock = vi.fn();
const useLoginMock = vi.fn();

vi.mock("@/hooks/useAppInfo", () => ({
  useAppInfo: () => useAppInfoMock(),
}));
vi.mock("@/features/auth/hooks/useMe", () => ({
  useMe: () => useMeMock(),
}));
vi.mock("@/features/auth/hooks/useLogin", () => ({
  useLogin: () => useLoginMock(),
}));
vi.mock("@/components/CubeLogo/CubeLogo", () => ({
  CubeLogo: () => <span data-testid="cube-logo" />,
}));

function renderLogin() {
  return render(
    <MantineProvider>
      <MemoryRouter basename="/v2" initialEntries={["/v2/login"]}>
        <LoginPage />
      </MemoryRouter>
    </MantineProvider>,
  );
}

describe("LoginPage parity additions", () => {
  beforeEach(() => {
    useAppInfoMock.mockReset();
    useMeMock.mockReset();
    useLoginMock.mockReset();
    useMeMock.mockReturnValue({ data: undefined });
    useLoginMock.mockReturnValue({
      mutate: vi.fn(),
      isPending: false,
      isError: false,
    });
    useAppInfoMock.mockReturnValue({ data: undefined });
  });

  it.each(["all", "admins", "off"])(
    "renders only app-info-authorized local controls (%s)",
    (policy) => {
      useAppInfoMock.mockReturnValue({
        data: {
          app_name: "ASM",
          auth: {
            oidc_enabled: true,
            oidc_available: false,
            oidc_display_name: "Company SSO",
            local_login: policy,
          },
        },
      });
      renderLogin();
      expect(screen.getByText(/SSO is unavailable/)).toBeInTheDocument();
      expect(
        screen.getByRole("button", { name: "Sign in with Company SSO" }),
      ).not.toHaveAttribute("href");
      if (policy === "all")
        expect(screen.getByLabelText("Username")).toBeInTheDocument();
      else expect(screen.queryByLabelText("Username")).not.toBeInTheDocument();
      if (policy === "admins")
        expect(
          screen.getByRole("button", { name: "Local administrator sign-in" }),
        ).toHaveAttribute("aria-expanded", "false");
    },
  );

  it("explains a rejected SSO client secret and keeps local sign-in", () => {
    useAppInfoMock.mockReturnValue({
      data: {
        app_name: "ASM",
        auth: {
          oidc_enabled: true,
          oidc_available: true,
          oidc_display_name: "Company SSO",
          local_login: "all",
        },
      },
    });
    render(
      <MantineProvider>
        <MemoryRouter
          initialEntries={["/login?sso_error=OIDC_CLIENT_REJECTED"]}
        >
          <LoginPage />
        </MemoryRouter>
      </MantineProvider>,
    );
    expect(
      screen.getByText(
        "Single sign-on is misconfigured. Ask your administrator to check the SSO client secret.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Username")).toBeInTheDocument();
  });

  it("does not expose a local form before effective policy arrives", () => {
    renderLogin();
    expect(screen.queryByLabelText("Username")).not.toBeInTheDocument();
    expect(screen.getByText("Loading sign-in options…")).toBeInTheDocument();
  });

  it("renders the GitHub link in the footer band", () => {
    renderLogin();
    const link = screen.getByRole("link", { name: /source on github/i });
    expect(link).toHaveAttribute("href", GITHUB_URL);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("renders the Documentation link in the footer band", () => {
    renderLogin();
    const link = screen.getByRole("link", { name: /documentation/i });
    expect(link).toHaveAttribute("href", DOCS_URL);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("shows no plain-HTTP hint on localhost", () => {
    useAppInfoMock.mockReturnValue({
      data: { app_name: "ASM", cookie_secure: true },
    });
    renderLogin();
    expect(screen.queryByText(/plain HTTP/)).not.toBeInTheDocument();
  });

  it.each([
    [true, "http:", "192.168.1.10", true],
    [true, "http:", "nas.lan", true],
    [true, "https:", "nas.lan", false],
    [true, "http:", "localhost", false],
    [true, "http:", "127.0.0.1", false],
    [false, "http:", "nas.lan", false],
    [undefined, "http:", "nas.lan", false],
  ])(
    "explains a dropped Secure cookie (secure=%s, %s//%s) -> %s",
    (secure, protocol, hostname, expected) => {
      expect(cookieDroppedOverHttp(secure, { protocol, hostname })).toBe(
        expected,
      );
    },
  );

  it("does NOT render app_description as a tagline on login", () => {
    // The earlier round briefly added a tagline under the heading;
    // user rejected it — app name is self-explanatory and the extra
    // line of grey text was visual noise. app_description stays in
    // the backend response for tooltip/about uses, but the login
    // surface keeps the bare title.
    useAppInfoMock.mockReturnValue({
      data: {
        app_name: "Another S3 Manager",
        app_description: "Some description",
        app_version: "1.0.0",
      },
    });
    renderLogin();
    expect(screen.queryByText(/some description/i)).not.toBeInTheDocument();
  });

  it("renders the version next to the GitHub link in the footer", () => {
    // Reversal of the earlier "no version on login" rule: user wanted the
    // footer to match the design mockup, which shows "v1.0.0 · GitHub
    // Source" together. Version only renders when app_version is set so
    // a dev build (where the value may be missing) keeps the footer
    // looking clean.
    useAppInfoMock.mockReturnValue({
      data: {
        app_name: "Another S3 Manager",
        app_description: "x",
        app_version: "1.0.0",
      },
    });
    renderLogin();
    expect(screen.getByText(/^v1\.0\.0$/)).toBeInTheDocument();
  });

  it("renders the GitHub link regardless of app_version (including dev)", () => {
    useAppInfoMock.mockReturnValue({
      data: {
        app_name: "Another S3 Manager",
        app_description: "x",
        app_version: "dev",
      },
    });
    renderLogin();
    expect(
      screen.getByRole("link", { name: /source on github/i }),
    ).toBeInTheDocument();
  });

  it("uses fallback app name when appInfo is not yet loaded", () => {
    renderLogin();
    expect(screen.getByText(/another s3 manager/i)).toBeInTheDocument();
  });

  // ---- expired-session redirect-loop guard ----

  function renderWithRoutes() {
    return render(
      <MantineProvider>
        <MemoryRouter
          initialEntries={[{ pathname: "/login", state: { from: "/r/foo" } }]}
        >
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/r/foo" element={<div>APP PAGE</div>} />
            <Route path="/" element={<div>HOME PAGE</div>} />
          </Routes>
        </MemoryRouter>
      </MantineProvider>,
    );
  }

  it.each([
    [{ from: "/oauth/consent" }, true],
    [{ from: "/r/foo" }, false],
    [null, false],
  ])("explains a sign-in asked for by an app's request only (%o)", (state, shown) => {
    render(
      <MantineProvider>
        <MemoryRouter initialEntries={[{ pathname: "/login", state }]}>
          <LoginPage />
        </MemoryRouter>
      </MantineProvider>,
    );
    const hint = screen.queryByText(
      "Sign in to review the app's request. Nothing is connected until you allow it.",
    );
    if (shown) expect(hint).toBeInTheDocument();
    else expect(hint).not.toBeInTheDocument();
  });

  it("bounces to the origin route when the session is valid (isSuccess)", async () => {
    useMeMock.mockReturnValue({ data: { username: "admin" }, isSuccess: true });
    renderWithRoutes();
    // Valid session → navigate to state.from (/r/foo); login form gone.
    await waitFor(() =>
      expect(screen.getByText("APP PAGE")).toBeInTheDocument(),
    );
    expect(
      screen.queryByRole("button", { name: "Sign in" }),
    ).not.toBeInTheDocument();
  });

  it("does NOT redirect when a stale me lingers but the session errored (no loop)", async () => {
    useAppInfoMock.mockReturnValue({
      data: {
        auth: {
          local_login: "all",
          oidc_enabled: false,
          oidc_available: false,
          oidc_display_name: "Company SSO",
        },
      },
    });
    // Expired session: /api/me keeps last-good data while the refetch 401s.
    // isSuccess=false must keep us on /login instead of bouncing back into the
    // app (which would ping-pong AuthGuard <-> LoginPage forever).
    useMeMock.mockReturnValue({
      data: { username: "admin" },
      isSuccess: false,
      isError: true,
    });
    renderWithRoutes();
    // Give the effect a tick; the login form must remain and no navigation.
    await Promise.resolve();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.queryByText("APP PAGE")).not.toBeInTheDocument();
    expect(screen.queryByText("HOME PAGE")).not.toBeInTheDocument();
  });
});
