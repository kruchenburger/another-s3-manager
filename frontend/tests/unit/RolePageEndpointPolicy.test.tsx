import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { RolePage } from "@/pages/RolePage";
import { ApiError } from "@/utils/apiError";

const { useBuckets, useMe } = vi.hoisted(() => ({
  useBuckets: vi.fn(),
  useMe: vi.fn(),
}));

vi.mock("@/features/files/hooks/useBuckets", () => ({ useBuckets }));
vi.mock("@/features/auth/hooks/useMe", () => ({ useMe }));

function renderRefusal(code: string, message: string, admin: boolean) {
  useMe.mockReturnValue({ data: { is_admin: admin } });
  useBuckets.mockReturnValue({
    data: ["stale-bucket"],
    isLoading: false,
    error: new ApiError(403, "Forbidden", { detail: { code, message } }),
  });
  render(
    <MantineProvider>
      <MemoryRouter>
        <RolePage />
      </MemoryRouter>
    </MantineProvider>,
  );
}

describe("RolePage storage endpoint policy", () => {
  it.each([true, false])(
    "shows the policy message verbatim (admin %s)",
    (admin) => {
      const message =
        "Role 'store': the operator has not allowed this endpoint.";
      renderRefusal("ENDPOINT_NOT_ALLOWED", message, admin);
      expect(screen.getByText(message)).toBeInTheDocument();
      expect(screen.queryByText(/allowed buckets/i)).not.toBeInTheDocument();
      expect(screen.queryByRole("link")).not.toBeInTheDocument();
    },
  );

  it("keeps the existing bucket hint for other storage denials", () => {
    renderRefusal("AccessDenied", "Bucket listing is forbidden.", false);
    expect(screen.getByText(/allowed buckets/i)).toBeInTheDocument();
  });
});
