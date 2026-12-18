import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/hooks/useAppInfo", () => ({ useAppInfo: () => ({ data: { app_name: "ASM" } }) }));
vi.mock("@/components/CubeLogo/CubeLogo", () => ({ CubeLogo: () => null }));

import { OAuthErrorPage } from "@/pages/OAuth/OAuthErrorPage";

function renderAt(url: string) {
  return render(
    <MantineProvider>
      <MemoryRouter initialEntries={[url]}>
        <OAuthErrorPage />
      </MemoryRouter>
    </MantineProvider>,
  );
}

describe("OAuthErrorPage", () => {
  it.each([
    ["CLIENT_NOT_ALLOWED", "This app isn't allowed to connect to this server", "Ask your administrator to add it."],
    ["INVALID_REDIRECT_URI", "This app's return address isn't allowed", /ask your administrator to check/],
    ["CLIENT_DOCUMENT_UNAVAILABLE", "This app's details could not be loaded", /Wait a minute/],
    ["INVALID_TARGET", "The app asked to connect to a different server", /server address/],
    ["BUSY", "Too many sign-ins are in progress", /Wait a minute/],
  ])("explains %s with the way out", (code, title, message) => {
    renderAt(`/oauth/error?code=${code}`);
    expect(screen.getByRole("heading", { name: title })).toBeInTheDocument();
    expect(screen.getByText(message)).toBeInTheDocument();
  });

  it("reads an unknown code as a malformed request and never echoes it", () => {
    renderAt("/oauth/error?code=%3Cb%3Ehello%3C%2Fb%3E");
    expect(screen.getByText("The app sent a request this server can't accept")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("hello");
  });
});
