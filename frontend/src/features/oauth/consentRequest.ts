import { storageKey } from "@/app/basePath";

// The consent request ID arrives in the URL fragment (#request=…) so it never reaches a
// server or proxy log (spec 3.2). Sign-in round trips drop the fragment, so the page keeps
// the ID in sessionStorage (this tab only) and restores it on return (spec 3.4).
const KEY = storageKey("asm-oauth-request");
const REQUEST_ID = /^[A-Za-z0-9_-]{16,256}$/;

/** Store the ID from a `#request=…` fragment, if any; return the ID to use. */
export function captureConsentRequest(hash: string): string | null {
  const fromHash = new URLSearchParams(hash.replace(/^#/, "")).get("request");
  if (fromHash && REQUEST_ID.test(fromHash)) {
    sessionStorage.setItem(KEY, fromHash);
    return fromHash;
  }
  return readConsentRequest();
}

export function readConsentRequest(): string | null {
  const stored = sessionStorage.getItem(KEY);
  return stored && REQUEST_ID.test(stored) ? stored : null;
}

export function clearConsentRequest(): void {
  sessionStorage.removeItem(KEY);
}

/** Router path of the consent page; sign-in pages return here. */
export const CONSENT_PATH = "/oauth/consent";
