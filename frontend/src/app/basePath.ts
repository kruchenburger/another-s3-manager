// The one home for the sub-path ASM is served under (ASM-86). One published bundle works
// under any base: the server injects <meta name="asm-base-path" content="/teamx"> (and a
// <base href>) into index.html, and everything that builds a browser URL goes through here.
// import.meta.env.BASE_URL is deliberately unused: the bundle is built with base "./".

function readBasePath(): string {
  if (typeof document === "undefined") return "";
  const meta = document.querySelector('meta[name="asm-base-path"]');
  return meta?.getAttribute("content") ?? "";
}

/** "" at the root (and in Vite dev), else "/seg[/seg...]" without a trailing slash. */
export const BASE_PATH = readBasePath();

/**
 * Prefix a root-relative path ("/api/...", "/") with the base path. Idempotent: a path that
 * already starts with the base is returned unchanged. The server refuses a base whose first
 * segment ASM uses itself (api, mcp, health, r, admin, ...), so the two cases never collide.
 * Absolute URLs, protocol-relative "//host" and relative paths are returned unchanged.
 */
export function withBase(path: string, base: string = BASE_PATH): string {
  if (!base || !path.startsWith("/") || path.startsWith("//")) return path;
  if (path === base || path.startsWith(`${base}/`)) return path;
  return base + path;
}

/**
 * Namespace a localStorage/sessionStorage key per instance, so two ASM instances on one
 * host name (one per team, the s3manager pattern) never share session or UI state.
 * Unchanged without a base, so existing keys survive the upgrade.
 */
export function storageKey(name: string, base: string = BASE_PATH): string {
  return base ? `${name}@${base}` : name;
}
