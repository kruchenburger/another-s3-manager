import { describe, expect, it } from "vitest";
import {
  APPROVED_HINT,
  bucketAccess,
  connectionLock,
  KEY_HINT,
  roleProblem,
} from "@/features/admin/configState";
import { stripIrrelevantFields } from "@/features/admin/api/roleShape";
import type { AppConfig, AppRole } from "@/types/api";

const config = (key_state = "available") =>
  ({
    schema_version: 2,
    configuration: { mode: "database", key_state, warnings: [] },
    roles: [],
  }) as unknown as AppConfig;
const role = (fields: Record<string, unknown>) =>
  ({ name: "A", type: "default", ...fields }) as unknown as AppRole;

describe("roleProblem", () => {
  it("has nothing to say about a usable role", () => {
    expect(roleProblem(role({ available: true }), config())).toBeNull();
    expect(roleProblem(role({}), undefined)).toBeNull();
  });

  it.each([
    ["available", "Enter this role's credentials again."],
    ["missing", KEY_HINT],
    ["mismatch", KEY_HINT],
  ])("names the way to repair credentials with the key %s", (key, hint) => {
    const broken = role({
      available: false,
      unavailable_code: "ROLE_CREDENTIAL_UNAVAILABLE",
    });
    expect(roleProblem(broken, config(key))).toEqual({
      label: "Credentials unavailable",
      hint,
    });
  });

  it("sends an unapproved connection to the operator", () => {
    const broken = role({
      available: false,
      unavailable_code: "ROLE_OPERATOR_APPROVAL_REQUIRED",
    });
    expect(roleProblem(broken, config())).toEqual({
      label: "Operator approval required",
      hint: "Ask the operator to run asm config approve-sse for this role.",
    });
  });

  it("shows the server's reason for anything else", () => {
    const broken = role({
      available: false,
      unavailable_code: "SOMETHING_NEW",
      unavailable_reason: "unknown type",
    });
    expect(roleProblem(broken, config())).toEqual({
      label: "Role unavailable",
      hint: "unknown type",
    });
  });
});

describe("connectionLock", () => {
  it("locks an approved connection", () => {
    expect(connectionLock(role({ sse_approved: true }), config())).toBe(
      APPROVED_HINT,
    );
  });

  it("locks every SSE-C role while no approval can be checked", () => {
    const sse = role({ sse_type: "SSE-C", sse_approved: false });
    expect(connectionLock(sse, config("missing"))).toBe(KEY_HINT);
    expect(connectionLock(sse, config())).toBeNull();
    expect(connectionLock(role({}), config("missing"))).toBeNull();
  });

  it("does not apply to config.json", () => {
    expect(
      connectionLock(role({ sse_approved: true }), {
        roles: [],
      } as unknown as AppConfig),
    ).toBeNull();
  });
});

describe("bucketAccess", () => {
  it.each([
    [undefined, "all"],
    [null, "all"],
    [[], "none"],
    [["a"], "selected"],
    // A damaged list never becomes every bucket.
    ["a", "selected"],
    [{}, "selected"],
  ])("reads %j as %s", (allowed_buckets, expected) => {
    expect(bucketAccess(role({ allowed_buckets }))).toBe(expected);
  });

  it.each([
    ["all", null],
    ["none", []],
    ["selected", ["typed"]],
  ])("sends %s as %j and never the choice itself", (bucket_access, sent) => {
    const out = stripIrrelevantFields(
      role({ bucket_access, allowed_buckets: ["typed"] }),
    );
    expect(out.allowed_buckets).toEqual(sent);
    expect(out).not.toHaveProperty("bucket_access");
  });
});
