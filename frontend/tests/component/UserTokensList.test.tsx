import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { UserTokensList } from "@/components/Admin/UserTokensList";
import * as tokensApi from "@/features/tokens/api/tokensApi";
import type { ApiTokenWithOwner } from "@/types/api";

function makeToken(
  overrides: Partial<ApiTokenWithOwner>,
): ApiTokenWithOwner {
  return {
    id: 1,
    name: "tok",
    is_read_only: true,
    max_read_bytes: 1024,
    created_at: "2026-01-01T00:00:00Z",
    last_used_at: null,
    revoked_at: null,
    owner_username: "alice",
    ...overrides,
  };
}

function renderList(props: { username: string; userId: number }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MantineProvider>
        <UserTokensList {...props} />
      </MantineProvider>
    </QueryClientProvider>,
  );
}

describe("UserTokensList", () => {
  it("renders empty state when user has no tokens", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockResolvedValue({ tokens: [] });
    renderList({ username: "alice", userId: 1 });
    await waitFor(() =>
      expect(screen.getByText(/no tokens issued yet/i)).toBeInTheDocument(),
    );
  });

  it("filters tokens by username", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockResolvedValue({
      tokens: [
        makeToken({ id: 1, name: "alice-token", owner_username: "alice" }),
        makeToken({ id: 2, name: "bob-token", owner_username: "bob" }),
      ],
    });

    renderList({ username: "alice", userId: 1 });
    await waitFor(() =>
      expect(screen.getByText("alice-token")).toBeInTheDocument(),
    );
    expect(screen.queryByText("bob-token")).not.toBeInTheDocument();
  });

  it("opens CreateTokenModal preselected to this user when 'Issue token on behalf' is clicked", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockResolvedValue({ tokens: [] });
    renderList({ username: "alice", userId: 1 });

    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: /issue token on behalf/i }),
      ).toBeInTheDocument(),
    );
    fireEvent.click(
      screen.getByRole("button", { name: /issue token on behalf/i }),
    );
    // CreateTokenModal title is "Create MCP token" (after Phase 6a-1 rename)
    expect(screen.getByText(/create mcp token/i)).toBeInTheDocument();
  });

  it("sends the owner's username with the issuance so a reused id is refused", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockResolvedValue({ tokens: [] });
    const create = vi.spyOn(tokensApi, "createAdminToken").mockResolvedValue({
      ...makeToken({ id: 9, name: "agent" }),
      token_plaintext: "as3m_x",
    });
    renderList({ username: "alice", userId: 1 });
    fireEvent.click(
      await screen.findByRole("button", { name: /issue token on behalf/i }),
    );
    // Opened from alice's card, the picker already holds alice.
    expect(screen.getByPlaceholderText(/pick the user/i)).toHaveValue("alice");
    fireEvent.change(screen.getByPlaceholderText(/claude desktop/i), {
      target: { value: "agent" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^create$/i }));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][0]).toMatchObject({
      user_id: 1,
      username: "alice",
      name: "agent",
    });
  });

  it("renders the footer note pointing users to self-serve", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockResolvedValue({ tokens: [] });
    renderList({ username: "alice", userId: 1 });
    await waitFor(() =>
      expect(
        screen.getByText(
          /user can also manage their own tokens at \/api-tokens/i,
        ),
      ).toBeInTheDocument(),
    );
  });

  // Note: the full create-then-show-plaintext flow is asserted in the E2E spec
  // (frontend/tests/e2e/api-tokens.spec.ts) because Mantine's Select picker
  // requires a real combobox interaction that jsdom doesn't render reliably.
  // Vitest here only guards the rendered shape; the regression where the
  // plaintext modal was missing entirely is covered by the visible markup.
});

describe("UserTokensList error rendering", () => {
  it("renders an inline error when fetchAdminTokens fails", async () => {
    vi.spyOn(tokensApi, "fetchAdminTokens").mockRejectedValue(
      new (await import("@/utils/apiError")).ApiError(500, "Internal Server Error", {
        detail: { code: "INTERNAL", message: "DB unavailable" },
      }),
    );
    renderList({ username: "alice", userId: 1 });
    await waitFor(() =>
      expect(screen.getByText(/couldn't load tokens/i)).toBeInTheDocument(),
    );
    expect(screen.getByText("DB unavailable")).toBeInTheDocument();
    // Should NOT show the "no tokens issued" empty copy when there's an error.
    expect(
      screen.queryByText(/no tokens issued yet/i),
    ).not.toBeInTheDocument();
  });
});
