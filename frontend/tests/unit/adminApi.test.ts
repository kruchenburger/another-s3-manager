import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/hooks/useApiClient", () => ({ apiRequest: vi.fn() }));

import { apiRequest } from "@/hooks/useApiClient";
import { saveConfig } from "@/features/admin/api/adminApi";
import type { AppConfig } from "@/types/api";

const config = { roles: [] } as unknown as AppConfig;

function sentHeaders(): Record<string, string> {
  return vi.mocked(apiRequest).mock.calls[0]![1]!.headers as Record<
    string,
    string
  >;
}

describe("saveConfig", () => {
  beforeEach(() => vi.mocked(apiRequest).mockReset());

  it("names the version the page was loaded with", async () => {
    await saveConfig(config, "12");
    expect(sentHeaders()["If-Match"]).toBe('"asm-config-12"');
  });

  it("returns what the server says it stored", async () => {
    const answer = { config: { ...config, generation: "13" } };
    vi.mocked(apiRequest).mockResolvedValue(answer);
    expect(await saveConfig(config, "12")).toEqual(answer);
  });

  it.each([[undefined], [null]])(
    "sends no precondition without a version (%s)",
    async (generation) => {
      await saveConfig(config, generation);
      expect(sentHeaders()).not.toHaveProperty("If-Match");
    },
  );
});
