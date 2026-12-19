import { ApiError, getErrorCode, getErrorMessage } from "@/utils/apiError";

/**
 * Readable messages for every refusal code of the SSO link routes. Codes not
 * listed here fall back to the generic admin error (getErrorMessage), which
 * shows the server's fixed message.
 */
export const SSO_LINK_ERROR_MESSAGES: Record<string, string> = {
  INVALID_JSON: "The request could not be read. Reload the page and try again.",
  INVALID_LINK_MODE: "Unknown link action. Reload the page and try again.",
  LINK_SAME_ACCOUNT: "An account cannot be merged into itself.",
  CONFIRM_USERNAME_MISMATCH:
    "The typed username does not match the SSO account being merged.",
  PASSWORD_REQUIRED: "Enter a temporary password to unlink SSO.",
  NOT_LOCAL: "This account already signs in with SSO.",
  ALREADY_LINKED:
    "This account already has an SSO link. Reload to see its current state.",
  LINK_TARGET_DISABLED: "This account is disabled. Enable it before linking SSO.",
  SOURCE_IS_SELF: "You can't merge the account you are signed in with.",
  SOURCE_NOT_SSO:
    "The selected account is no longer an SSO account of the current identity provider.",
  SOURCE_DISABLED: "The selected SSO account is disabled. Enable it to merge it.",
  LAST_LOCAL_ADMIN:
    "This is the last enabled administrator who signs in with a password. Add another local administrator first.",
  LINK_STATE_CHANGED:
    "This account changed since the dialog was opened. The details were reloaded; check them and try again.",
  EMAIL_LINKING_OFF:
    "The operator has to turn on auth.oidc.email_linking first (see docs).",
  SSO_NOT_CONFIGURED: "SSO is not configured on this instance.",
  ADMIN_NEEDS_MERGE: "Administrators can only be linked by merging.",
  LINK_EMAIL_PENDING: "Another account already waits for an SSO sign-in with this email.",
  LINK_EMAIL_IN_USE:
    "An SSO account with this email already exists. Use Existing SSO account instead.",
  NOT_LINKED: "This account has no SSO link anymore. Reload to see its current state.",
  LOCAL_LOGIN_UNAVAILABLE:
    "Local sign-in is off for this account. Change LOCAL_LOGIN first or use console recovery.",
  INVALID_LINK_DAYS: "Choose a whole number of days from 1 to 180.",
  INVALID_LINK_EMAIL: "Enter a valid email address.",
};

type PolicyDetail = { error?: unknown; failed_requirements?: unknown };

export function ssoLinkErrorMessage(err: unknown): string {
  const code = getErrorCode(err);
  if (code && code in SSO_LINK_ERROR_MESSAGES) {
    return SSO_LINK_ERROR_MESSAGES[code];
  }
  // The temporary password is checked by the admin reset validator, whose 422
  // carries `{error, failed_requirements}` instead of a code.
  if (err instanceof ApiError && err.status === 422) {
    const detail = (err.body as { detail?: PolicyDetail } | null)?.detail;
    if (detail && typeof detail === "object") {
      const failed = Array.isArray(detail.failed_requirements)
        ? detail.failed_requirements.filter(
            (x): x is string => typeof x === "string",
          )
        : [];
      if (typeof detail.error === "string") {
        return failed.length > 0
          ? `${detail.error}: ${failed.join(", ")}`
          : detail.error;
      }
    }
  }
  return getErrorMessage(err);
}

/** True when the refusal means the shown state is stale and must be reloaded. */
export function isStaleSsoLinkError(err: unknown): boolean {
  const code = getErrorCode(err);
  return (
    code === "LINK_STATE_CHANGED" ||
    code === "ALREADY_LINKED" ||
    code === "NOT_LINKED" ||
    code === "NOT_LOCAL" ||
    (err instanceof ApiError && err.status === 404)
  );
}
