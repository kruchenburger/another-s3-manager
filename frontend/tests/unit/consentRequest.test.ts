import { beforeEach, describe, expect, it } from "vitest";
import {
  captureConsentRequest,
  clearConsentRequest,
  readConsentRequest,
} from "@/features/oauth/consentRequest";

const ID = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde";

describe("consent request storage", () => {
  beforeEach(() => clearConsentRequest());

  it("stores the ID from the fragment and restores it without one", () => {
    expect(captureConsentRequest(`#request=${ID}`)).toBe(ID);
    expect(captureConsentRequest("")).toBe(ID);
    expect(readConsentRequest()).toBe(ID);
  });

  it("ignores a malformed ID", () => {
    expect(captureConsentRequest("#request=%3Cscript%3E")).toBeNull();
    expect(captureConsentRequest("#request=short")).toBeNull();
  });

  it("is cleared after the decision", () => {
    captureConsentRequest(`#request=${ID}`);
    clearConsentRequest();
    expect(readConsentRequest()).toBeNull();
  });
});
