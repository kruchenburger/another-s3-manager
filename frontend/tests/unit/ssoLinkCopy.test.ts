import { describe, expect, it } from "vitest";
import { ssoLinkConsequences } from "@/components/Admin/SsoLinkConfirmModal";
import {
  SSO_LINK_ERROR_MESSAGES,
  isStaleSsoLinkError,
  ssoLinkErrorMessage,
} from "@/features/admin/api/ssoLinkErrors";
import { ApiError } from "@/utils/apiError";
import type { SsoLinkCandidate, SsoLinkPreview } from "@/types/api";

const preview: SsoLinkPreview = {
  user_id: 3,
  username: "kits",
  is_admin: false,
  is_disabled: false,
  must_change_password: false,
  sso_link: { state: "none" },
  mode: "initial",
  sso_configured: true,
  email_linking: true,
  local_login: "all",
  active_pats: 2,
  actions: ["merge", "pending"],
  confirm: {},
  pending_unavailable_reason: null,
  unlink_unavailable_reason: null,
};

const candidate: SsoLinkCandidate = {
  id: 7,
  username: "x",
  created_at: "2026-12-01T10:00:00Z",
  subject: "s",
  email: null,
  last_login_at: null,
  is_disabled: false,
  active_pats: 1,
  roles: [],
  is_admin: false,
  confirm: "c",
};

describe("merge confirmation copy", () => {
  it("lists deletion, roles, password and kept tokens in initial mode", () => {
    expect(
      ssoLinkConsequences({ kind: "merge", candidate, mode: "initial" }, preview),
    ).toEqual([
      "x will be deleted. Its 1 MCP token will be revoked.",
      "x's roles are not transferred: none.",
      "kits will sign in with SSO only. Its password is removed.",
      "kits keeps its 2 MCP tokens.",
    ]);
  });

  it("says tokens are revoked when a password change was pending, and adds the sync line", () => {
    const lines = ssoLinkConsequences(
      {
        kind: "merge",
        candidate: { ...candidate, roles: ["A", "B"], active_pats: 3 },
        mode: "sync",
      },
      { ...preview, must_change_password: true },
    );
    expect(lines).toContain("x will be deleted. Its 3 MCP tokens will be revoked.");
    expect(lines).toContain("x's roles are not transferred: A, B.");
    expect(lines).toContain(
      "kits's 2 MCP tokens will be revoked because a password change was pending.",
    );
    expect(lines).not.toContain("kits keeps its 2 MCP tokens.");
    expect(lines).toContain(
      "Access will come from the SSO role mapping at kits's next sign-in. Until then kits's tokens do not work.",
    );
  });
});

describe("unlink, remove and pending copy", () => {
  it("unlink names revoked tokens and the new-account warning", () => {
    const lines = ssoLinkConsequences({ kind: "unlink" }, preview);
    expect(lines).toContain("kits's 2 MCP tokens will be revoked.");
    expect(lines).toContain(
      "The next SSO sign-in of this person creates a new account unless you link it again.",
    );
    expect(lines.join(" ")).not.toMatch(/Enable it afterwards/);
  });

  it("remove keeps the password and warns about a new account", () => {
    const lines = ssoLinkConsequences({ kind: "remove" }, preview);
    expect(lines[0]).toMatch(/password, MCP tokens and every other setting stay/);
    expect(lines[1]).toBe("A later SSO sign-in of this person creates a new account.");
  });

  it("pending states the email, the days and the token policy", () => {
    const lines = ssoLinkConsequences(
      { kind: "pending", email: "a@b.c", days: 1 },
      preview,
      new Date("2026-12-16T10:00:00Z"),
    );
    expect(lines[0]).toMatch(/verified email a@b\.c/);
    expect(lines[1]).toMatch(/^The link expires in 1 day \(/);
    expect(lines[2]).toMatch(/^MCP tokens that exist when they first sign in with SSO are kept/);
  });
});

function refusal(status: number, code: string) {
  return new ApiError(status, "x", { detail: { code, message: `server ${code}` } });
}

describe("SSO link error mapping", () => {
  it.each(Object.keys(SSO_LINK_ERROR_MESSAGES))("maps %s to its own text", (code) => {
    expect(ssoLinkErrorMessage(refusal(409, code))).toBe(SSO_LINK_ERROR_MESSAGES[code]);
  });

  it("covers every refusal code of the contract", () => {
    for (const code of [
      "INVALID_JSON", "INVALID_LINK_MODE", "LINK_SAME_ACCOUNT", "CONFIRM_USERNAME_MISMATCH",
      "PASSWORD_REQUIRED", "NOT_LOCAL", "ALREADY_LINKED", "LINK_TARGET_DISABLED",
      "SOURCE_IS_SELF", "SOURCE_NOT_SSO", "SOURCE_DISABLED", "LAST_LOCAL_ADMIN",
      "LINK_STATE_CHANGED", "EMAIL_LINKING_OFF", "SSO_NOT_CONFIGURED", "ADMIN_NEEDS_MERGE",
      "LINK_EMAIL_PENDING", "LINK_EMAIL_IN_USE", "NOT_LINKED", "LOCAL_LOGIN_UNAVAILABLE",
      "INVALID_LINK_DAYS", "INVALID_LINK_EMAIL",
    ]) {
      expect(SSO_LINK_ERROR_MESSAGES).toHaveProperty(code);
    }
  });

  it("falls back to the generic admin error for an unknown code", () => {
    expect(ssoLinkErrorMessage(refusal(409, "SOMETHING_NEW"))).toBe("server SOMETHING_NEW");
    expect(ssoLinkErrorMessage(new ApiError(404, "Not Found", { detail: "User not found" }))).toBe(
      "User not found",
    );
  });

  it("reads the password policy 422", () => {
    const err = new ApiError(422, "Unprocessable", {
      detail: {
        error: "Password does not meet policy",
        failed_requirements: ["min_length", "min_digits"],
      },
    });
    expect(ssoLinkErrorMessage(err)).toBe(
      "Password does not meet policy: min_length, min_digits",
    );
  });

  it("treats a changed state and a missing account as stale", () => {
    expect(isStaleSsoLinkError(refusal(409, "LINK_STATE_CHANGED"))).toBe(true);
    expect(isStaleSsoLinkError(new ApiError(404, "x", { detail: "User not found" }))).toBe(true);
    expect(isStaleSsoLinkError(refusal(400, "CONFIRM_USERNAME_MISMATCH"))).toBe(false);
  });
});
