import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";

// basePath.ts reads the server-injected meta once at module load, so each case sets the
// meta first and then imports fresh modules.
function setMeta(content: string | null) {
  document.head
    .querySelectorAll('meta[name="asm-base-path"]')
    .forEach((m) => m.remove());
  if (content === null) return;
  const meta = document.createElement("meta");
  meta.setAttribute("name", "asm-base-path");
  meta.setAttribute("content", content);
  document.head.appendChild(meta);
}

afterEach(() => {
  setMeta(null);
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("basePath", () => {
  it("is empty without the meta (Vite dev) and reads it when present", async () => {
    vi.resetModules();
    setMeta(null);
    expect((await import("@/app/basePath")).BASE_PATH).toBe("");
    vi.resetModules();
    setMeta("/teamx");
    expect((await import("@/app/basePath")).BASE_PATH).toBe("/teamx");
  });

  it("withBase prefixes root-relative paths and is idempotent", async () => {
    const { withBase } = await import("@/app/basePath");
    expect(withBase("/api/me", "/teamx")).toBe("/teamx/api/me");
    expect(withBase("/", "/teamx")).toBe("/teamx/");
    expect(withBase("/teamx/api/me", "/teamx")).toBe("/teamx/api/me");
    expect(withBase("/teamx", "/teamx")).toBe("/teamx");
    expect(withBase(withBase("/mcp/", "/a/b"), "/a/b")).toBe("/a/b/mcp/");
    // A lookalike first segment is not "already prefixed".
    expect(withBase("/teamxy/api", "/teamx")).toBe("/teamx/teamxy/api");
    for (const untouched of [
      "https://s3.example/x",
      "//evil.example/x",
      "relative/path",
      "",
    ]) {
      expect(withBase(untouched, "/teamx")).toBe(untouched);
    }
    expect(withBase("/api/me", "")).toBe("/api/me");
  });

  it("storageKey namespaces only under a base", async () => {
    const { storageKey } = await import("@/app/basePath");
    expect(storageKey("csrf_token", "")).toBe("csrf_token");
    expect(storageKey("csrf_token", "/teamx")).toBe("csrf_token@/teamx");
  });
});

describe("consumers under /teamx", () => {
  beforeEach(() => {
    vi.resetModules();
    setMeta("/teamx");
  });

  it("apiRequest prefixes the URL", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    const { apiRequest } = await import("@/hooks/useApiClient");
    await apiRequest("/api/me");
    expect(fetchMock.mock.calls[0][0]).toBe("/teamx/api/me");
  });

  it("the router uses the base as basename", async () => {
    const { router } = await import("@/app/router");
    expect(router.basename).toBe("/teamx");
  });

  it("oidcStartUrl, the download URL and the upload XHR carry the base", async () => {
    const { oidcStartUrl } = await import("@/features/auth/api/authApi");
    expect(oidcStartUrl("/r/x")).toBe(
      "/teamx/api/auth/oidc/login?return_to=%2Fr%2Fx",
    );
    const { buildDownloadUrl, uploadFile } =
      await import("@/features/files/api/filesApi");
    expect(buildDownloadUrl("b", "r", "a.txt")).toBe(
      "/teamx/api/buckets/b/download?role=r&path=a.txt",
    );

    const opened: unknown[][] = [];
    class FakeXhr {
      upload = {};
      withCredentials = false;
      open(...args: unknown[]) {
        opened.push(args);
      }
      setRequestHeader() {}
      send() {}
      abort() {}
    }
    vi.stubGlobal("XMLHttpRequest", FakeXhr);
    void uploadFile("b", "r", "k", new File(["x"], "k"));
    expect(opened[0][1]).toBe("/teamx/api/buckets/b/upload");
  });

  it("storage keys are namespaced", async () => {
    const { setCsrfToken } = await import("@/utils/csrf");
    setCsrfToken("t");
    expect(sessionStorage.getItem("csrf_token@/teamx")).toBe("t");
    expect(sessionStorage.getItem("csrf_token")).toBeNull();
    sessionStorage.clear();
    const { jobsStorageKey } =
      await import("@/features/files/jobs/MoveJobsProvider");
    expect(jobsStorageKey("alice", "j1")).toBe(
      "as3m:move-jobs:v2@/teamx:alice:j1",
    );
  });

  it("the MCP token modal advertises the URL under the base", async () => {
    const { TokenPlaintextModal } =
      await import("@/components/Tokens/TokenPlaintextModal");
    render(
      <MantineProvider>
        <TokenPlaintextModal opened onClose={() => {}} plaintext="as3m_x" />
      </MantineProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: /show mcp config/i }));
    expect(screen.getByText(/mcpServers/).textContent).toContain(
      `"url": "${window.location.origin}/teamx/mcp/"`,
    );
  });
});

describe("without a base", () => {
  it("keeps URLs and storage keys unchanged", async () => {
    vi.resetModules();
    setMeta(null);
    const { buildDownloadUrl } = await import("@/features/files/api/filesApi");
    expect(buildDownloadUrl("b", "r", "a")).toBe(
      "/api/buckets/b/download?role=r&path=a",
    );
    const { jobsStorageKey } =
      await import("@/features/files/jobs/MoveJobsProvider");
    expect(jobsStorageKey("alice")).toBe("as3m:move-jobs:v1:alice");
  });
});

// Every browser URL to the server goes through basePath.ts: no raw literal "/api", "/mcp"
// or "/health" may reach fetch(, xhr.open(, href= or location.assign( anywhere else.
describe("no unprefixed server URL outside basePath.ts", () => {
  const SRC = join(__dirname, "..", "..", "src");

  function files(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) return files(path);
      return /\.(ts|tsx)$/.test(name) ? [path] : [];
    });
  }

  function withoutComments(source: string): string {
    return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  }

  const literal = String.raw`["'\x60]/(?:api|mcp|health)\b`;
  const patterns = [
    new RegExp(String.raw`\bfetch\(\s*${literal}`),
    new RegExp(String.raw`\.open\(\s*["'\x60][A-Z]+["'\x60]\s*,\s*${literal}`),
    new RegExp(String.raw`\bhref=\{?\s*${literal}`),
    new RegExp(String.raw`location\.assign\(\s*${literal}`),
    new RegExp(String.raw`import\.meta\.env\.BASE_URL`),
  ];

  it("finds none", () => {
    const offenders: string[] = [];
    for (const path of files(SRC)) {
      if (path.endsWith(join("app", "basePath.ts"))) continue;
      const source = withoutComments(readFileSync(path, "utf-8"));
      for (const pattern of patterns) {
        if (pattern.test(source))
          offenders.push(`${relative(SRC, path)}: ${pattern}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("would catch an offender", () => {
    expect(patterns[0].test('fetch("/api/x")')).toBe(true);
    expect(patterns[1].test('xhr.open("POST", `/api/x`)')).toBe(true);
    expect(patterns[2].test('href="/mcp/"')).toBe(true);
    expect(patterns[3].test('window.location.assign("/health")')).toBe(true);
    expect(patterns[0].test('fetch(withBase("/api/x"))')).toBe(false);
  });
});
