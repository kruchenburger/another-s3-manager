import { test, expect, type APIRequestContext } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";

// The OAuth phase of the fake OP lane (scripts/ci/run-oidc-e2e.sh): ASM restarted with
// a loopback PUBLIC_URL, MCP_OAUTH_ENABLED=true and one admin-added client.
test.skip(!process.env.OIDC_OAUTH_E2E, "Requires the OAuth phase of the fake OP CI lane");

const CLIENT_ID = "adm_e2e";
const CLIENT_NAME = "E2E client";
// A loopback redirect the browser never reaches: the test intercepts it.
const REDIRECT = "http://127.0.0.1:33418/callback";
const MCP_HEADERS = {
  "Content-Type": "application/json",
  Accept: "application/json, text/event-stream",
};

function base64url(bytes: Buffer): string {
  return bytes
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function callTool(
  request: APIRequestContext,
  bearer: string,
  name: string,
  args: Record<string, unknown>,
) {
  return request.post("/mcp", {
    headers: { ...MCP_HEADERS, Authorization: `Bearer ${bearer}` },
    data: {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    },
  });
}

/** The JSON-RPC message of a /mcp answer, sent as JSON or as one SSE event. */
function rpcMessage(text: string) {
  const line = text.split(/\r?\n/).find((l) => l.startsWith("data:"));
  return JSON.parse(line ? line.slice("data:".length) : text);
}

test("test_mcp_oauth_round_trip_through_sso", async ({ page, request }) => {
  const base = (process.env.E2E_BASE_URL ?? "").replace(/\/$/, "");
  expect(base).not.toBe("");
  const resource = `${base}/mcp`;
  const verifier = base64url(randomBytes(32));
  const challenge = base64url(createHash("sha256").update(verifier).digest());
  const state = base64url(randomBytes(16));
  const seen: { callback?: URL } = {};
  await page.route((url) => url.host === "127.0.0.1:33418", async (route) => {
    seen.callback = new URL(route.request().url());
    await route.fulfill({ status: 200, contentType: "text/plain", body: "ok" });
  });

  // 1. The app opens the browser; nobody is signed in, so the consent page asks for it.
  const authorize = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    scope: "mcp:read mcp:write",
    resource,
  });
  await page.goto(`/oauth/authorize?${authorize}`);
  await page.getByRole("button", { name: /^Sign in with / }).click();
  await page.getByLabel("Fixture subject").fill("oauth-user");
  await page.getByRole("button", { name: "Continue", exact: true }).click();

  // 2. Back on the consent page through SSO's return_to: write access stays unticked.
  await page.waitForURL((url) => url.pathname === "/oauth/consent");
  await expect(page.getByText("Added by your administrator")).toBeVisible();
  const write = page.getByRole("checkbox", {
    name: "Allow this app to change and delete files",
  });
  await expect(write).not.toBeChecked();
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  await expect.poll(() => seen.callback?.searchParams.get("code") ?? "").not.toBe("");
  const callback = seen.callback as URL;
  expect(callback.searchParams.get("state")).toBe(state);
  expect(callback.searchParams.get("iss")).toBe(base);

  // 3. Token exchange with PKCE: the grant is read-only whatever the app asked for.
  const exchanged = await request.post("/oauth/token", {
    form: {
      grant_type: "authorization_code",
      code: callback.searchParams.get("code") as string,
      client_id: CLIENT_ID,
      code_verifier: verifier,
      redirect_uri: REDIRECT,
      resource,
    },
  });
  expect(exchanged.status()).toBe(200);
  const tokens = await exchanged.json();
  expect(tokens.token_type).toBe("Bearer");
  expect(tokens.scope).toBe("mcp:read");

  // 4. The bearer works on /mcp, and a write tool gets the read-only refusal.
  const roles = await callTool(request, tokens.access_token, "list_roles", {});
  expect(roles.status()).toBe(200);
  expect(rpcMessage(await roles.text()).result.isError).toBeFalsy();
  const upload = await callTool(request, tokens.access_token, "upload_file", {
    role: "none",
    bucket: "none",
    path: "x.txt",
    content_base64: "aGk=",
  });
  const uploadResult = rpcMessage(await upload.text()).result;
  expect(uploadResult.isError).toBe(true);
  expect(JSON.stringify(uploadResult.content)).toContain("READ_ONLY_GRANT");

  // 5. Disconnect in Connected apps cuts the bearer and the refresh token at once.
  await page.goto("/api-tokens");
  await page.getByRole("button", { name: `Disconnect ${CLIENT_NAME}` }).click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Disconnect", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: `Disconnect ${CLIENT_NAME}` }),
  ).toHaveCount(0);

  const refused = await callTool(request, tokens.access_token, "list_roles", {});
  expect(refused.status()).toBe(401);
  expect(refused.headers()["www-authenticate"]).toContain(
    `resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"`,
  );
  const refreshed = await request.post("/oauth/token", {
    form: {
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      client_id: CLIENT_ID,
    },
  });
  expect((await refreshed.json()).error).toBe("invalid_grant");
});
