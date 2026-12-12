import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { FileActions } from "@/components/FileBrowser/FileActions";

function renderActions(
  overrides: Partial<React.ComponentProps<typeof FileActions>> = {},
) {
  return render(
    <MantineProvider>
      <FileActions
        isDirectory={false}
        canPreview={false}
        onDownload={vi.fn()}
        onCopyUrl={vi.fn()}
        onDelete={vi.fn()}
        {...overrides}
      />
    </MantineProvider>,
  );
}

describe("FileActions delete enable/disable", () => {
  it("Delete is enabled by default", () => {
    renderActions();
    const btn = screen.getByLabelText("Delete");
    expect(btn).not.toBeDisabled();
  });

  it("Delete is disabled when disabled=true", () => {
    renderActions({ disabled: true });
    const btn = screen.getByLabelText("Delete");
    expect(btn).toBeDisabled();
  });

  it("disabled button carries the config-aware reason via data attribute", () => {
    renderActions({ disabled: true });
    const btn = screen.getByLabelText("Delete");
    expect(btn.getAttribute("data-disabled-reason")).toBe(
      "Deletion is disabled in the server config.",
    );
  });
});

describe("FileActions temporary links", () => {
  const reason =
    "Temporary links aren't available for role 'r': its objects are encrypted with a customer key (SSE-C).";

  it("Copy URL is enabled by default", () => {
    renderActions();
    expect(screen.getByRole("button", { name: "Copy URL" })).not.toBeDisabled();
  });

  it("Copy URL renders disabled with the reason for an SSE-C role", () => {
    renderActions({ presignUnavailableReason: reason, onCopyUrlWithTtl: vi.fn() });
    const button = screen.getByRole("button", { name: "Copy URL" });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("data-disabled-reason", reason);
    // Download stays available: it goes through ASM with the role's key.
    expect(screen.getByRole("button", { name: "Download" })).not.toBeDisabled();
  });
});
