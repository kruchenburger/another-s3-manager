import type { BrowserContext } from "@playwright/test";

/**
 * Answers /api/config like a server whose settings are stored in the database: the real
 * answer plus the fields of a versioned configuration. Every save must name the version.
 *
 * The test server keeps its settings in config.json, hence this stand-in. The server side of
 * the same rules is covered by tests/test_web_stored_configuration.py.
 */
export async function serveStoredConfig(
  context: BrowserContext,
): Promise<void> {
  let generation = 7;
  let maxClientLoad = 10000;
  // The real answer to the last GET; a page always loads before it saves.
  let loaded: Record<string, unknown> = {};
  const roles = [
    {
      name: "Files",
      type: "default",
      description: "team files",
      allowed_buckets: ["one"],
      available: true,
      sse_approved: false,
    },
    {
      name: "Closed",
      type: "default",
      description: "",
      allowed_buckets: [],
      available: true,
      sse_approved: false,
    },
    {
      name: "Broken",
      type: "s3_compatible",
      endpoint_url: "https://s3.example.com",
      access_key_id: "K",
      allowed_buckets: null,
      available: false,
      unavailable_code: "ROLE_CREDENTIAL_UNAVAILABLE",
      unavailable_reason: "a stored credential can't be read",
      sse_approved: false,
    },
  ];
  const current = () => ({
    ...loaded,
    max_client_load: maxClientLoad,
    roles,
    schema_version: 2,
    generation: String(generation),
    is_read_only: false,
    configuration: {
      mode: "database",
      endpoint_policy: "compatible",
      key_state: "available",
      warnings: ["ENDPOINT_COMPATIBILITY"],
    },
  });
  await context.route(
    (url) => url.pathname.endsWith("/api/config"),
    async (route) => {
      const request = route.request();
      if (request.method() === "GET") {
        const response = await route.fetch();
        loaded = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ json: current() });
        return;
      }
      if (request.headers()["if-match"] !== `"asm-config-${generation}"`) {
        await route.fulfill({
          status: 412,
          json: {
            detail: {
              code: "CONFIG_CONFLICT",
              message: "The configuration changed.",
              current_generation: String(generation),
            },
          },
        });
        return;
      }
      const saved = request.postDataJSON() as { max_client_load: number };
      maxClientLoad = saved.max_client_load;
      generation += 1;
      await route.fulfill({
        json: {
          message: "Configuration updated",
          generation: String(generation),
          config: current(),
        },
      });
    },
  );
}
