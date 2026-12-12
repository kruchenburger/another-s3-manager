import { describe, it, expect } from "vitest";
import { DOCS_URL, GITHUB_URL, docsPage } from "@/constants/links";

describe("GITHUB_URL", () => {
  it("points at the another-s3-manager repository on github.com", () => {
    expect(GITHUB_URL).toBe("https://github.com/kruchenburger/another-s3-manager");
  });

  it("is an https URL (so target=_blank rel=noopener is meaningful)", () => {
    expect(GITHUB_URL.startsWith("https://")).toBe(true);
  });
});

describe("DOCS_URL", () => {
  it("points at the documentation site", () => {
    expect(DOCS_URL).toBe(
      "https://kruchenburger.github.io/another-s3-manager/",
    );
  });

  it("builds directory-style page URLs", () => {
    expect(docsPage("migrating-from-s3manager")).toBe(
      "https://kruchenburger.github.io/another-s3-manager/migrating-from-s3manager/",
    );
  });
});
