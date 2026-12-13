import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { Notifications } from "@mantine/notifications";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { ChangePasswordPage } from "@/pages/ChangePasswordPage";

vi.mock("@/features/auth/api/authApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/features/auth/api/authApi")>();
  return { ...actual, changeMyPassword: vi.fn(async () => undefined) };
});

const POLICY = {
  password_min_length: 8,
  password_min_uppercase: 1,
  password_min_lowercase: 1,
  password_min_digits: 1,
  password_min_special: 0,
};

// The policy now comes from /api/me (the only endpoint a must-change session may read).
const useMeMock = vi.fn();
vi.mock("@/features/auth/hooks/useMe", () => ({
  useMe: () => useMeMock(),
}));

import { changeMyPassword } from "@/features/auth/api/authApi";

beforeEach(() => {
  vi.mocked(changeMyPassword).mockClear();
  useMeMock.mockReset();
  useMeMock.mockReturnValue({
    data: { must_change_password: false, password_policy: POLICY },
    isLoading: false,
    isError: false,
    isSuccess: true,
  });
});

function LocationProbe() { return <div data-testid="location">{useLocation().pathname}</div>; }

function renderPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MantineProvider>
        <Notifications />
        <MemoryRouter>
          <ChangePasswordPage />
          <LocationProbe />
        </MemoryRouter>
      </MantineProvider>
    </QueryClientProvider>,
  );
}

describe("ChangePasswordPage", () => {
  it("submits when fields are valid and policy is met", async () => {
    renderPage();
    // Wait for the policy to load — Save button is disabled until then.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /change password/i })).not.toBeDisabled(),
    );
    fireEvent.change(screen.getByLabelText(/current password/i), { target: { value: "OldPass1" } });
    fireEvent.change(screen.getByLabelText(/^new password/i), { target: { value: "NewPass456" } });
    fireEvent.change(screen.getByLabelText(/confirm new password/i), { target: { value: "NewPass456" } });
    fireEvent.click(screen.getByRole("button", { name: /change password/i }));
    await waitFor(() =>
      expect(changeMyPassword).toHaveBeenCalledWith({
        current_password: "OldPass1",
        new_password: "NewPass456",
      }),
    );
    await waitFor(() => expect(screen.getByTestId("location")).toHaveTextContent("/login"));
  });

  it("blocks submit when confirm does not match", async () => {
    renderPage();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /change password/i })).not.toBeDisabled(),
    );
    fireEvent.change(screen.getByLabelText(/current password/i), { target: { value: "OldPass1" } });
    fireEvent.change(screen.getByLabelText(/^new password/i), { target: { value: "NewPass456" } });
    fireEvent.change(screen.getByLabelText(/confirm new password/i), { target: { value: "DifferentPass1" } });
    fireEvent.click(screen.getByRole("button", { name: /change password/i }));
    await waitFor(() => expect(screen.getByText(/does not match/i)).toBeInTheDocument());
    expect(changeMyPassword).not.toHaveBeenCalled();
  });

  it("blocks submit when new password fails policy (missing uppercase)", async () => {
    renderPage();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /change password/i })).not.toBeDisabled(),
    );
    fireEvent.change(screen.getByLabelText(/current password/i), { target: { value: "OldPass1" } });
    fireEvent.change(screen.getByLabelText(/^new password/i), { target: { value: "weakpass1" } }); // no uppercase
    fireEvent.change(screen.getByLabelText(/confirm new password/i), { target: { value: "weakpass1" } });
    fireEvent.click(screen.getByRole("button", { name: /change password/i }));
    await waitFor(() => expect(screen.getByText(/password does not meet policy/i)).toBeInTheDocument());
    expect(changeMyPassword).not.toHaveBeenCalled();
  });

  it("renders the requirements checklist next to the New password field", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByText(/at least 8 characters/i)).toBeInTheDocument());
    expect(screen.getByText(/at least 1 uppercase letter/i)).toBeInTheDocument();
    expect(screen.getByText(/at least 1 lowercase letter/i)).toBeInTheDocument();
    expect(screen.getByText(/at least 1 digit/i)).toBeInTheDocument();
  });

  it("unblocks submit when policy fetch fails (server is final source of truth)", async () => {
    useMeMock.mockReturnValue({ data: undefined, isLoading: false, isError: true, isSuccess: false });
    renderPage();
    // Even without a policy, the user can submit and rely on backend 422 validation.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /change password/i })).not.toBeDisabled(),
    );
    // Checklist absent because policy is undefined
    expect(screen.queryByText(/at least \d+ character/i)).not.toBeInTheDocument();
  });
});
