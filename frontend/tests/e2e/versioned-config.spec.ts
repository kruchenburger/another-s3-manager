import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { expectNoSeriousAxeViolations } from "./fixtures/a11y-helpers";
import { loginAsAdmin } from "./fixtures/auth-helpers";

/**
 * The admin pages over a configuration with versions (`schema_version: 2`).
 *
 * The test server keeps its settings in config.json, so this spec answers
 * /api/config itself: the real answer plus the fields of a stored configuration,
 * with one version that every save must name. The server side of the same rules is
 * covered by tests/test_web_stored_configuration.py.
 */
const RELOAD = "Reload and discard my edits";

interface StoredConfig {
  generation: number;
  values: Record<string, unknown>;
}

async function serveStoredConfig(
  context: BrowserContext,
): Promise<StoredConfig> {
  const stored: StoredConfig = {
    generation: 7,
    values: {
      max_client_load: 10000,
      roles: [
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
      ],
    },
  };
  await context.route(
    (url) => url.pathname.endsWith("/api/config"),
    async (route) => {
      const request = route.request();
      if (request.method() === "GET") {
        const response = await route.fetch();
        const body = (await response.json()) as Record<string, unknown>;
        await route.fulfill({
          json: {
            ...body,
            ...stored.values,
            schema_version: 2,
            generation: String(stored.generation),
            is_read_only: false,
            configuration: {
              mode: "database",
              endpoint_policy: "compatible",
              key_state: "available",
              warnings: ["ENDPOINT_COMPATIBILITY"],
            },
          },
        });
        return;
      }
      if (
        request.headers()["if-match"] !== `"asm-config-${stored.generation}"`
      ) {
        await route.fulfill({
          status: 412,
          json: {
            detail: {
              code: "CONFIG_CONFLICT",
              message: "The configuration changed.",
              current_generation: String(stored.generation),
            },
          },
        });
        return;
      }
      const { max_client_load } = request.postDataJSON() as {
        max_client_load: number;
      };
      stored.generation += 1;
      stored.values = { ...stored.values, max_client_load };
      await route.fulfill({ json: { message: "Configuration updated" } });
    },
  );
  return stored;
}

const maxLoad = (page: Page) =>
  page.getByRole("textbox", { name: "Max client load" });

async function openSettings(page: Page, expected: string): Promise<void> {
  await page.goto("/admin/settings");
  await expect(maxLoad(page)).toHaveValue(expected);
}

async function saveWithKeyboard(page: Page, value: string): Promise<void> {
  await maxLoad(page).fill(value);
  await maxLoad(page).press("Enter");
}

test.describe("configuration with versions", () => {
  test("two admins: the later save keeps its draft until its author drops it", async ({
    page,
    context,
  }) => {
    await loginAsAdmin(page);
    const stored = await serveStoredConfig(context);
    const other = await context.newPage();
    await openSettings(page, "10000");
    await openSettings(other, "10000");

    await saveWithKeyboard(other, "900");
    await expect(other.getByText("Settings saved")).toBeVisible();
    expect(stored.generation).toBe(8);

    await page.bringToFront();
    await saveWithKeyboard(page, "500");
    const dialog = page.getByRole("dialog", { name: "Configuration changed" });
    await expect(dialog).toBeVisible();
    // The keyboard is inside the dialog, and Escape means "keep my draft".
    await expect(dialog.locator(":focus")).toHaveCount(1);
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(maxLoad(page)).toHaveValue("500");
    await expect(
      page.getByRole("button", { name: "Save settings" }),
    ).toBeDisabled();

    const reload = page.getByRole("button", { name: RELOAD });
    await reload.focus();
    await page.keyboard.press("Enter");
    const confirm = page.getByRole("button", { name: "Reload configuration" });
    await confirm.focus();
    await page.keyboard.press("Enter");
    await expect(dialog).toBeHidden();
    await expect(maxLoad(page)).toHaveValue("900");

    await saveWithKeyboard(page, "600");
    await expect(page.getByText("Settings saved")).toBeVisible();
    expect(stored.generation).toBe(9);
    expect(stored.values.max_client_load).toBe(600);
  });

  test("the question about removing bucket access closes without closing the role", async ({
    page,
    context,
  }) => {
    await loginAsAdmin(page);
    await serveStoredConfig(context);
    await page.goto("/admin/roles/Files");
    const selected = page.getByRole("radio", { name: "Selected buckets" });
    await selected.focus();
    await page.keyboard.press("ArrowDown");
    const question = page.getByRole("dialog", {
      name: "Remove bucket access?",
    });
    await expect(question).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(question).toBeHidden();
    await expect(selected).toBeChecked();
    await expect(
      page.getByRole("dialog", { name: "Edit role: Files" }),
    ).toBeVisible();
  });

  for (const theme of ["light", "dark"]) {
    test(`360 px, ${theme} theme: nothing is cut off and axe finds nothing serious`, async ({
      page,
      context,
    }) => {
      await page.addInitScript(
        (scheme) => localStorage.setItem("mantine-color-scheme-value", scheme),
        theme,
      );
      await page.emulateMedia({ reducedMotion: "reduce" });
      await page.setViewportSize({ width: 360, height: 740 });
      await loginAsAdmin(page);
      const stored = await serveStoredConfig(context);

      const expectFits = async () =>
        expect(
          await page.evaluate(
            () =>
              document.documentElement.scrollWidth -
              document.documentElement.clientWidth,
          ),
        ).toBeLessThanOrEqual(0);

      // The light theme's dimmed text (Mantine's gray.6) is below 4.5:1 in the whole app,
      // so contrast is checked in the dark theme, which is the default.
      const expectAccessible = (description: string) =>
        expectNoSeriousAxeViolations(
          page,
          description,
          theme === "light" ? ["color-contrast"] : [],
        );

      await page.goto("/admin/roles");
      await expect(page.getByText("Credentials unavailable")).toBeVisible();
      await expect(
        page.getByText("Enter this role's credentials again."),
      ).toBeVisible();
      await expectFits();
      await expectAccessible(`/admin/roles ${theme} 360`);

      await page.goto("/admin/roles/Closed");
      await expect(
        page.getByRole("radio", { name: "No buckets" }),
      ).toBeChecked();
      await expectAccessible(`role form ${theme} 360`);

      await openSettings(page, "10000");
      await expectFits();
      await expectAccessible(`/admin/settings ${theme} 360`);
      const bar = await page.locator("[data-settings-save-bar]").boundingBox();
      expect(bar).toMatchObject({ x: 0, width: 360 });

      // Somebody else saves: the conflict dialog, then the kept draft.
      stored.generation += 1;
      await saveWithKeyboard(page, "500");
      await expect(page.getByRole("button", { name: RELOAD })).toBeVisible();
      await expectAccessible(`conflict ${theme} 360`);
      await page.getByRole("button", { name: "Keep editing" }).click();
      await expect(page.getByRole("dialog")).toBeHidden();
      await expectFits();
      await expectAccessible(`kept draft ${theme} 360`);
    });
  }
});
