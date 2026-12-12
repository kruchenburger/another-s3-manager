import { describe, expect, it } from "vitest";
import {
  roleAllowsDelete,
  sseKeyEnvError,
  sseKeyEnvFor,
  stripIrrelevantFields,
} from "@/features/admin/api/roleShape";
import type { AppRole } from "@/types/api";

describe("roleAllowsDelete", () => {
  it("allows an absent field", () => {
    expect(roleAllowsDelete({})).toBe(true);
  });
  it.each([[true, true], [false, false], [undefined, false], [null, false], ["true", false], ["false", false], [1, false], [0, false]])(
    "decodes explicit %s without coercion", (value, expected) => {
      expect(roleAllowsDelete({ allow_delete: value })).toBe(expected);
    },
  );
});

describe("stripIrrelevantFields encryption", () => {
  const base = { name: "team-a", type: "default" } as AppRole;

  it("always sends sse_type, null when encryption is off", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_kms_key_id: "k",
      sse_customer_key_env: "SSE_KEY",
    });
    expect(out.sse_type).toBeNull();
    expect(out).not.toHaveProperty("sse_kms_key_id");
    expect(out).not.toHaveProperty("sse_customer_key_env");
  });

  it("sends a trimmed KMS key ID only for SSE-KMS", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_type: "SSE-KMS",
      sse_kms_key_id: "  alias/x ",
      sse_customer_key_env: "ASM_SSE_KEY_TEAM_A",
    });
    expect(out.sse_kms_key_id).toBe("alias/x");
    expect(out).not.toHaveProperty("sse_customer_key_env");
  });

  it("leaves a blank KMS key ID out so the server keeps the stored one", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_type: "SSE-KMS",
      sse_kms_key_id: "   ",
      sse_kms_key_id_set: true,
    });
    expect(out).not.toHaveProperty("sse_kms_key_id");
    expect(out).not.toHaveProperty("sse_kms_key_id_set");
  });

  it("derives the SSE-C key variable from the role name, ignoring the form value", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_type: "SSE-C",
      sse_customer_key_env: "SSE_KEY",
      sse_kms_key_id: "k",
    });
    expect(out.sse_customer_key_env).toBe("ASM_SSE_KEY_TEAM_A");
    expect(out).not.toHaveProperty("sse_kms_key_id");
  });

  it.each([
    ["minio", "ASM_SSE_KEY_MINIO"],
    ["team-a", "ASM_SSE_KEY_TEAM_A"],
    ["Prod R2.eu", "ASM_SSE_KEY_PROD_R2_EU"],
  ])("maps role %s to %s like the server", (name, variable) => {
    expect(sseKeyEnvFor(name)).toBe(variable);
  });
});

describe("KMS key ID clearing", () => {
  const base = { name: "k", type: "default", sse_type: "SSE-KMS" } as AppRole;

  it("sends the clear flag instead of a typed key ID", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_kms_key_id: "alias/typed",
      sse_kms_key_id_clear: true,
    });
    expect(out.sse_kms_key_id_clear).toBe(true);
    expect(out).not.toHaveProperty("sse_kms_key_id");
  });

  it("never sends the flag outside SSE-KMS", () => {
    const out = stripIrrelevantFields({
      ...base,
      sse_type: "SSE-S3",
      sse_kms_key_id_clear: true,
    });
    expect(out).not.toHaveProperty("sse_kms_key_id_clear");
  });
});

describe("sseKeyEnvError (mirrors config.check_roles_encryption)", () => {
  it("refuses a name without A-Z or 0-9", () => {
    expect(sseKeyEnvError("ключ", [])).toMatch(/rename the role/);
  });

  it.each([
    ["a_b", "a-b"],
    ["team-a", "Team A"],
  ])("refuses %s when SSE-C role %s maps to the same variable", (name, other) => {
    expect(sseKeyEnvError(name, [{ name: other, sse_type: "SSE-C" }])).toBe(
      `Role '${other}' already reads its key from ${sseKeyEnvFor(name)}; rename one of them`,
    );
  });

  it("ignores roles that don't use SSE-C", () => {
    expect(sseKeyEnvError("a_b", [{ name: "a-b", sse_type: "SSE-S3" }])).toBeNull();
  });
});
