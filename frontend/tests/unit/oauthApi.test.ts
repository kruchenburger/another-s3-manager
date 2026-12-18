import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  decideOAuthRequest,
  disconnectApp,
  fetchConnectedApps,
  fetchOAuthRequest,
} from "@/features/oauth/api/oauthApi";
import { clearCsrfToken, setCsrfToken } from "@/utils/csrf";

function json(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("oauthApi", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    clearCsrfToken();
    setCsrfToken("csrf-test");
  });

  afterEach(() => vi.unstubAllGlobals());

  it("reads the request with its ID in a header, never in the URL, plus CSRF", async () => {
    fetchMock.mockResolvedValue(json({ client_name: "x" }));
    await fetchOAuthRequest("req-id-123");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/oauth/request");
    expect(init.method).toBe("GET");
    expect(init.headers).toMatchObject({ "X-OAuth-Request": "req-id-123", "X-CSRF-Token": "csrf-test" });
  });

  it("posts the decision as JSON with the request header", async () => {
    fetchMock.mockResolvedValue(json({ redirect: "http://127.0.0.1/cb?code=x" }));
    const result = await decideOAuthRequest("req-id-123", { approve: true, allow_write: false });
    expect(result.redirect).toBe("http://127.0.0.1/cb?code=x");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/oauth/decision");
    expect(init.method).toBe("POST");
    expect(init.body).toBe(JSON.stringify({ approve: true, allow_write: false }));
    expect(init.headers).toMatchObject({
      "X-OAuth-Request": "req-id-123",
      "X-CSRF-Token": "csrf-test",
      "Content-Type": "application/json",
    });
  });

  it("lists and disconnects connected apps", async () => {
    fetchMock.mockResolvedValueOnce(json({ apps: [] })).mockResolvedValueOnce(json({ ok: true }));
    expect(await fetchConnectedApps()).toEqual({ apps: [] });
    await disconnectApp(7);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/me/connected-apps");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/me/connected-apps/7");
    expect(fetchMock.mock.calls[1][1].method).toBe("DELETE");
  });
});
