import type { SsoLinkState } from "@/types/api";

interface SsoLinkStateMeta {
  /** Sentence shown in the drawer's Sign-in section. */
  label: string;
  /** Compact badge for the users table; null shows nothing. */
  badge: string | null;
  color: string;
}

// One home for how each SSO link state reads in the admin UI.
export const SSO_LINK_STATE_META: Record<SsoLinkState, SsoLinkStateMeta> = {
  none: { label: "No SSO link", badge: null, color: "gray" },
  pending: {
    label: "Waiting for the first SSO sign-in",
    badge: "SSO pending",
    color: "blue",
  },
  pending_expired: {
    label: "Pending link expired",
    badge: "SSO link expired",
    color: "gray",
  },
  pending_invalidated: {
    label: "Cancelled by a password change or account change",
    badge: "SSO link cancelled",
    color: "gray",
  },
  pending_issuer_changed: {
    label: "Pending link for a different identity provider",
    badge: "SSO link: other provider",
    color: "orange",
  },
  // The "SSO" source badge already says it; no second badge for a plain linked account.
  linked: { label: "Linked to SSO", badge: null, color: "teal" },
  linked_issuer_changed: {
    label: "Linked to a different identity provider",
    badge: "SSO: other provider",
    color: "orange",
  },
  retained: {
    label: "SSO identity kept after a switch to local sign-in; SSO sign-in is refused",
    badge: "SSO link retained",
    color: "gray",
  },
};

export function pluralTokens(n: number): string {
  return `${n} MCP token${n === 1 ? "" : "s"}`;
}
