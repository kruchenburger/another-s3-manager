// The one text table for the MCP app-connection screens (spec 9): the error page and
// every consent state are keyed by the same fixed codes. Plain words only: the UI never
// says grant, CIMD, PKCE or OAuth.
import type { ConnectedApp, OAuthClientKind, OAuthRefusal } from "@/types/api";

export interface StateText {
  title: string;
  message: string;
}

const START_AGAIN = "Start again from your app.";

export const OAUTH_STATE_TEXT: Record<string, StateText> = {
  OAUTH_REQUEST_EXPIRED: {
    title: "This request expired",
    message: START_AGAIN,
  },
  OAUTH_REQUEST_DECIDED: {
    title: "This request was already answered",
    message: "Your choice was sent to the app. To connect again, start from your app.",
  },
  OAUTH_OTHER_BROWSER: {
    title: "Open this from the app on this device",
    message:
      "This request was started in another browser. Start again from your app on this device.",
  },
  OAUTH_OFF: {
    title: "Connecting apps is turned off on this server",
    message: "Ask your administrator if you need to connect an app.",
  },
  MCP_OFF: {
    title: "MCP is turned off on this server",
    message: "Ask your administrator if you need to connect an app.",
  },
  BUSY: {
    title: "Too many sign-ins are in progress",
    message: "Wait a minute, then start again from your app.",
  },
  // A busy decision keeps the request: the person retries on the same page.
  DECISION_BUSY: {
    title: "Too many sign-ins are in progress",
    message: "Wait a minute, then try again.",
  },
  SSO_UNAVAILABLE: {
    title: "Single sign-on is unavailable right now",
    message: "Try again shortly, or contact your administrator.",
  },
  CLIENT_DOCUMENT_UNAVAILABLE: {
    title: "This app's details could not be loaded",
    message:
      "Wait a minute, then start again from your app. If this keeps happening, contact your administrator.",
  },
  CLIENT_NOT_ALLOWED: {
    title: "This app isn't allowed to connect to this server",
    message: "Ask your administrator to add it.",
  },
  INVALID_REDIRECT_URI: {
    title: "This app's return address isn't allowed",
    message:
      "Start again from your app. If this keeps happening, ask your administrator to check the app's entry.",
  },
  INVALID_TARGET: {
    title: "The app asked to connect to a different server",
    message: "Check the server address in your app's settings, then start again.",
  },
  INVALID_CLIENT: {
    title: "The app identified itself incorrectly",
    message: `${START_AGAIN} If this keeps happening, contact the app's developer.`,
  },
  INVALID_SCOPE: {
    title: "The app asked for access this server doesn't offer",
    message: `${START_AGAIN} If this keeps happening, contact the app's developer.`,
  },
  UNSUPPORTED_RESPONSE_TYPE: {
    title: "The app sent a request this server can't accept",
    message: `${START_AGAIN} If this keeps happening, contact the app's developer.`,
  },
  INVALID_REQUEST: {
    title: "The app sent a request this server can't accept",
    message: `${START_AGAIN} If this keeps happening, contact the app's developer.`,
  },
  PASSWORD_CHANGE: {
    title: "Change your password first",
    message:
      "Your administrator set or reset your password. Choose a new one, then approve the app.",
  },
};

/** Text for a fixed code; unknown codes read as a malformed request. */
export function oauthStateText(code: string | null | undefined): StateText {
  return (code && OAUTH_STATE_TEXT[code]) || OAUTH_STATE_TEXT.INVALID_REQUEST;
}

/** Why this account may not connect, with the way out. */
export const OAUTH_REFUSAL_TEXT: Record<OAuthRefusal, string> = {
  PASSWORD_SIGN_IN_NOT_ALLOWED:
    "Your account can't connect apps after signing in with a password. Sign in with SSO, then approve again.",
  ADMIN_NOT_ALLOWED:
    "Admin accounts can't connect apps on this server. Sign in with a non-admin account.",
  CLIENT_NOT_ALLOWED:
    "This app is no longer allowed to connect to this server. Ask your administrator to add it.",
  GRANT_LIMIT:
    "You've reached the limit of connected apps. Disconnect one on the MCP tokens page, then start again from your app.",
  NOT_ALLOWED:
    "Your account can't connect apps right now. Contact your administrator.",
};

export function refusalText(refusal: string | null | undefined): string {
  return OAUTH_REFUSAL_TEXT[(refusal ?? "NOT_ALLOWED") as OAuthRefusal] ??
    OAUTH_REFUSAL_TEXT.NOT_ALLOWED;
}

/** How the app is labelled (spec 5.1); "Known app" means its host is trusted here. */
export function clientLabel(app: {
  client_kind: OAuthClientKind;
  client_host: string;
  client_id?: string | null;
}): string {
  if (app.client_kind === "known") return `Known app: ${app.client_host}`;
  if (app.client_kind === "configured") return "Added by your administrator";
  return `Unknown app, says it is ${app.client_id ?? app.client_host}`;
}

/**
 * Where access goes after approval: a host, this computer for a loopback return, or
 * whatever opens a private scheme (the server sends `cursor://`). Any local app can listen
 * on loopback or claim a scheme, so these never name the client.
 */
export function destinationLabel(redirectHost: string): string {
  if (redirectHost === "loopback") return "an app on this computer";
  if (redirectHost.endsWith("://")) {
    return `the app on this computer that opens ${redirectHost} links`;
  }
  return redirectHost;
}

/** What a connected app may do. */
export function accessLabel(access: ConnectedApp["access"]): string {
  return access === "read_write" ? "Read & write" : "Read only";
}

/** Why a connected app stopped working (oauth_grants.revoked_reason). */
const REVOKED_REASON_TEXT: Record<string, string> = {
  disconnected: "You disconnected it",
  client_revoked: "The app signed out",
  expired: "Its time ran out",
  account: "Your account was changed or disabled",
  session_epoch: "All your sessions were ended",
  password_change_required: "Your password has to be changed",
  local_login: "Password sign-in is no longer allowed for your account",
  client_policy: "This app is no longer allowed on this server",
  admin_policy: "Admin accounts can no longer connect apps",
  sso_freshness: "Your SSO access changed",
  refresh_reuse: "Ended for safety: its sign-in was used twice",
  code_reuse: "Ended for safety: its sign-in was used twice",
  oauth_disabled: "Connecting apps is turned off on this server",
  mcp_disabled: "MCP is turned off on this server",
  resource_changed: "The server's address changed. Connect the app again",
};

export function revokedReasonText(reason: string | null): string {
  return (reason && REVOKED_REASON_TEXT[reason]) || "Ended by the server";
}
