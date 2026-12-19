import { describe, it, expect } from "vitest";
import {
  publishedConfig,
  toWritableConfig,
} from "@/features/admin/api/configShape";
import type { AppConfig } from "@/types/api";

const config = {
  roles: [
    { name: "local", type: "s3_compatible", managed_by_env: true },
    { name: "Files", type: "default" },
    { name: "Kept", type: "default", managed_by_env: false },
  ],
  enable_lazy_loading: true,
  max_file_size: 1024,
  max_client_load: 10,
  presigned_url_default_ttl: 60,
  presigned_url_max_ttl: 120,
  disable_deletion: false,
  is_read_only: false,
  data_dir: "/app/data",
} as unknown as AppConfig;

describe("toWritableConfig", () => {
  it("leaves roles set by environment variables out of the save payload", () => {
    expect(toWritableConfig(config).roles.map((r) => r.name)).toEqual([
      "Files",
      "Kept",
    ]);
  });

  it("still strips response-only fields", () => {
    const writable = toWritableConfig(config) as unknown as Record<
      string,
      unknown
    >;
    expect(writable).not.toHaveProperty("is_read_only");
    expect(writable).not.toHaveProperty("data_dir");
  });
});

describe("toWritableConfig with versions", () => {
  it("sends the version and drops every response-only marker", () => {
    const writable = toWritableConfig({
      ...config,
      schema_version: 2,
      generation: "7",
      configuration: {
        mode: "database",
        endpoint_policy: "strict",
        key_state: "available",
        warnings: [],
      },
      roles: [
        {
          name: "Broken",
          type: "azure",
          allowed_buckets: "one",
          future: { kept: true },
          available: false,
          unavailable_code: "ROLE_INVALID",
          unavailable_reason: "unknown type",
          sse_approved: false,
        },
      ],
    } as unknown as AppConfig);
    expect(writable.schema_version).toBe(2);
    expect(writable).not.toHaveProperty("generation");
    expect(writable).not.toHaveProperty("configuration");
    // A role that can't be used goes back exactly as it was received.
    expect(writable.roles).toEqual([
      {
        name: "Broken",
        type: "azure",
        allowed_buckets: "one",
        future: { kept: true },
      },
    ]);
  });

  it("sends no version for config.json", () => {
    expect(toWritableConfig(config)).not.toHaveProperty("schema_version");
  });
});

describe("publishedConfig", () => {
  const before = {
    ...config,
    schema_version: 2,
    generation: "7",
    data_dir: "/app/data",
    roles: [
      { name: "local", type: "default", managed_by_env: true },
      {
        name: "Broken",
        type: "azure",
        available: false,
        unavailable_code: "ROLE_INVALID",
      },
      {
        name: "Keys",
        type: "credentials",
        access_key_id: "K",
        sse_type: "SSE-KMS",
        sse_kms_key_id_set: true,
        available: false,
        unavailable_code: "ROLE_CREDENTIAL_UNAVAILABLE",
        sse_approved: false,
      },
      { name: "Gone", type: "default", available: true },
    ],
  } as unknown as AppConfig;

  it("is the saved document under its new version, without the typed secret", () => {
    const sent = toWritableConfig(before);
    const saved = {
      ...sent,
      max_client_load: 5,
      roles: sent.roles
        .filter((role) => role.name !== "Gone")
        .map((role) =>
          role.name === "Keys" ? { ...role, secret_access_key: "typed" } : role,
        ),
    };
    const after = publishedConfig(before, saved, "8");
    expect(after).toMatchObject({
      generation: "8",
      max_client_load: 5,
      data_dir: "/app/data",
    });
    expect(after.roles).toEqual([
      before.roles[0],
      // Untouched, so still unusable.
      before.roles[1],
      {
        name: "Keys",
        type: "credentials",
        access_key_id: "K",
        sse_type: "SSE-KMS",
        sse_kms_key_id_set: true,
        available: true,
        sse_approved: false,
      },
    ]);
    expect(JSON.stringify(after)).not.toContain("typed");
  });
});

describe("toWritableConfig encryption", () => {
  it("drops the response-only sse_kms_key_id_set marker", () => {
    const withMarker = {
      ...config,
      roles: [
        {
          name: "Kms",
          type: "default",
          sse_type: "SSE-KMS",
          sse_kms_key_id_set: true,
          sse_key_from_env: true,
        },
      ],
    } as unknown as AppConfig;
    const [role] = toWritableConfig(withMarker).roles;
    expect(role).not.toHaveProperty("sse_kms_key_id_set");
    expect(role).not.toHaveProperty("sse_key_from_env");
    expect(role!.sse_type).toBe("SSE-KMS");
  });
});
