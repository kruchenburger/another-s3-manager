import { describe, it, expect } from "vitest";
import { toWritableConfig } from "@/features/admin/api/configShape";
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
