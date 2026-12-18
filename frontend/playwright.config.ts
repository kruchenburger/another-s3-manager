import { defineConfig, devices } from "@playwright/test";

if (process.env.OIDC_E2E && !process.env.OIDC_PRIVATE_OUTPUT) {
  throw new Error(
    "OIDC browser checks require an isolated private output directory",
  );
}

/**
 * E2E env contract:
 * - E2E_BASE_URL          Base URL of the app (default http://localhost:8080)
 * - E2E_ADMIN_USERNAME    Admin user for login (default 'admin')
 * - E2E_ADMIN_PASSWORD    Admin password (default 'TestPass1' — policy-compliant)
 * - E2E_MINIO_ROLE        Role name in config that points to MinIO (default 'MinIO-e2e')
 * - E2E_MINIO_BUCKET      Bucket name with seeded fixtures (default 'e2e-test')
 *
 * Locally:
 *   docker compose -f docker-compose.yml -f docker/docker-compose.minio.yml up --build -d
 *   # add a MinIO-e2e role to data/config.json (or via the admin UI):
 *   # {"name":"MinIO-e2e","type":"s3_compatible","access_key_id":"minioadmin",
 *   #  "secret_access_key":"minioadmin","endpoint_url":"http://minio:9000",
 *   #  "addressing_style":"path","allowed_buckets":["e2e-test"]}
 *   cd frontend && npx playwright test
 */
const ministackIgnore = process.env.E2E_IGNORE_MINISTACK
  ? ["**/ministack.spec.ts"]
  : [];

export default defineConfig({
  testDir: "./tests/e2e",
  // The ministack spec needs the AWS emulator (S3+IAM+STS) on :4566, which only
  // the dedicated `e2e-ministack` CI job (or the local ministack compose overlay)
  // provides. The MinIO CI job sets E2E_IGNORE_MINISTACK=1 so those 4 tests
  // don't burn 3 retries × 30s each against a backend that can't serve them.
  testIgnore: [
    ...ministackIgnore,
    ...(!process.env.OIDC_E2E ? ["**/oidc-login.spec.ts"] : []),
    ...(!process.env.OIDC_OAUTH_E2E ? ["**/oidc-oauth.spec.ts"] : []),
  ],
  outputDir: process.env.OIDC_E2E
    ? process.env.OIDC_PRIVATE_OUTPUT
    : "test-results",
  fullyParallel: false, // tests share the same backend DB; run sequentially to avoid races
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  // Explicit html reporter: CI uploads playwright-report/ as an artifact on
  // failure, and without "html" here that directory is never created (the
  // default CI reporter is dot-only), so the upload step finds nothing.
  reporter: process.env.OIDC_E2E
    ? "dot"
    : process.env.CI
      ? [["dot"], ["html", { open: "never" }]]
      : "list",
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:8080",
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      testIgnore: [
        ...ministackIgnore,
        "**/oidc-login.spec.ts",
        "**/oidc-oauth.spec.ts",
      ],
      use: { ...devices["Desktop Chrome"] },
    },
    ...(process.env.OIDC_E2E
      ? [
          {
            name: "oidc",
            testMatch: "**/oidc-login.spec.ts",
            use: {
              ...devices["Desktop Chrome"],
              trace: "off" as const,
              video: "off" as const,
              screenshot: "off" as const,
            },
          },
          {
            // The MCP OAuth round trip: a second phase of the same lane (1.8.0).
            name: "oidc-oauth",
            testMatch: "**/oidc-oauth.spec.ts",
            use: {
              ...devices["Desktop Chrome"],
              trace: "off" as const,
              video: "off" as const,
              screenshot: "off" as const,
            },
          },
        ]
      : []),
    // mobile project disabled for Phase 3b — re-enable in Phase 7 with mobile-specific specs
  ],
  // No webServer: backend must be started before Playwright runs.
  // Locally: `docker compose -f docker-compose.yml -f docker/docker-compose.minio.yml up`.
  // CI (.github/workflows/ci.yml `e2e` job): backend started via `nohup uv run ... &`.
});
