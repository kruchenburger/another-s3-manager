import { describe, it, expect, vi } from "vitest";
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { usePasswordPolicy } from "@/features/auth/hooks/usePasswordPolicy";

vi.mock("@/features/auth/api/authApi", () => ({
  fetchMe: vi.fn(),
}));

import { fetchMe } from "@/features/auth/api/authApi";

function wrapper({ children }: { children: React.ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

const policy = {
  password_min_length: 12,
  password_min_uppercase: 2,
  password_min_lowercase: 1,
  password_min_digits: 1,
  password_min_special: 0,
};

describe("usePasswordPolicy", () => {
  it("reads the policy from /api/me (the one endpoint a pending-password session may read)", async () => {
    vi.mocked(fetchMe).mockResolvedValueOnce({
      username: "alice",
      is_admin: false,
      csrf_token: "csrf",
      theme: "auto",
      app_name: "ASM",
      app_version: "dev",
      allowed_roles: [],
      default_role: null,
      must_change_password: true,
      disable_deletion: false,
      max_file_size: 1,
      password_policy: policy,
    } as never);
    const { result } = renderHook(() => usePasswordPolicy(), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(result.current.data).toEqual(policy);
    expect(result.current.isError).toBe(false);
  });

  it("propagates loading state while me is fetching", () => {
    vi.mocked(fetchMe).mockImplementationOnce(() => new Promise(() => {}));
    const { result } = renderHook(() => usePasswordPolicy(), { wrapper });
    expect(result.current.isLoading).toBe(true);
    expect(result.current.data).toBeUndefined();
  });

  it("reports an error when me fails, so the page shows its policy warning", async () => {
    vi.mocked(fetchMe).mockRejectedValueOnce(new Error("boom"));
    const { result } = renderHook(() => usePasswordPolicy(), { wrapper });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.data).toBeUndefined();
  });
});
