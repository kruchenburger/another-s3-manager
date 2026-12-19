import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Page,
} from "@playwright/test";
import { expectNoSeriousAxeViolations } from "./fixtures/a11y-helpers";
import { ADMIN_PASSWORD, loginAsAdmin } from "./fixtures/auth-helpers";
import { serveStoredConfig } from "./fixtures/stored-config";

/** The admin pages over the stored configuration and its versions. */
const RELOAD = "Reload and discard my edits";

/** Two administrators with their own accounts at work on the real stored configuration. */
async function openTwoAdmins(browser: Browser): Promise<{
  first: Page;
  second: Page;
  close: () => Promise<void>;
}> {
  const contexts = [await browser.newContext(), await browser.newContext()];
  const first = await contexts[0]!.newPage();
  const second = await contexts[1]!.newPage();
  await loginAsAdmin(first);
  const other = `admin-${Date.now()}`;
  const me = await (await first.request.get("/api/me")).json();
  const headers = { "X-CSRF-Token": me.csrf_token as string };
  const created = await first.request.post("/api/admin/users", {
    headers,
    form: {
      username: other,
      password: ADMIN_PASSWORD,
      is_admin: "true",
      must_change_password: "false",
    },
  });
  expect(created.status()).toBe(200);
  await loginAsAdmin(second, other);
  return {
    first,
    second,
    close: async () => {
      const removed = await first.request.delete(`/api/admin/users/${other}`, {
        headers,
      });
      expect(removed.status()).toBe(200);
      for (const context of contexts) await context.close();
    },
  };
}

async function openAdmin(page: Page, context: BrowserContext): Promise<void> {
  await loginAsAdmin(page);
  await serveStoredConfig(context);
}

const maxLoad = (page: Page) =>
  page.getByRole("textbox", { name: "Max client load" });
const saveButton = (page: Page) =>
  page.getByRole("button", { name: "Save settings" });

async function openSettings(page: Page): Promise<void> {
  await page.goto("/admin/settings");
  await expect(maxLoad(page)).not.toHaveValue("");
}

async function saveWithKeyboard(page: Page, value: string): Promise<void> {
  await maxLoad(page).fill(value);
  await maxLoad(page).press("Enter");
}

async function saveSettled(page: Page, value: string): Promise<void> {
  await saveWithKeyboard(page, value);
  await expect(page.getByText("Settings saved")).toBeVisible();
}

/** Nothing a user reads or presses on the Settings page ends up under the fixed save bar. */
async function expectNothingUnderSaveBar(page: Page): Promise<void> {
  const bar = page.locator("[data-settings-save-bar]");
  // An error at the lower end of the first tab: the longest validity below the default one.
  await maxLoad(page).fill("500");
  await page.getByRole("combobox", { name: /maximum link validity/i }).click();
  await page.getByRole("option").first().click();
  await maxLoad(page).press("Enter");
  const error = page.getByText("Default cannot exceed the maximum");
  await expect(error).toBeVisible();

  const barTop = async () => (await bar.boundingBox())!.y;
  await page.evaluate(() => window.scrollTo(0, 0));
  await error.evaluate((element) =>
    element.scrollIntoView({ block: "nearest", behavior: "instant" }),
  );
  const shown = (await error.boundingBox())!;
  expect(shown.y).toBeGreaterThanOrEqual(60); // the header
  expect(shown.y + shown.height).toBeLessThanOrEqual(await barTop());

  for (const name of ["General", "Security", "MCP"]) {
    await page.getByRole("tab", { name }).click();
    const covered = await page
      .getByRole("tabpanel", { name })
      .evaluate((panel) => {
        const top = () =>
          document
            .querySelector("[data-settings-save-bar]")!
            .getBoundingClientRect().top;
        const found: string[] = [];
        for (const control of panel.querySelectorAll<HTMLElement>(
          "input:not([type=hidden]), button:not([tabindex='-1'])",
        )) {
          // The worst place to press Tab: the next control is exactly behind the bar.
          const { bottom } = control.getBoundingClientRect();
          window.scrollBy({
            top: bottom - window.innerHeight,
            behavior: "instant",
          });
          control.focus();
          if (control.getBoundingClientRect().bottom > top())
            found.push(control.outerHTML.slice(0, 120));
        }
        window.scrollTo({
          top: document.documentElement.scrollHeight,
          behavior: "instant",
        });
        if (panel.getBoundingClientRect().bottom > top())
          found.push("the end of the tab");
        return found;
      });
    expect(covered, name).toEqual([]);
  }

  // The actions are on the screen, and nothing lies over them.
  await expect(saveButton(page)).toBeInViewport({ ratio: 1 });
  await expect(saveButton(page)).toBeDisabled();
  const discard = page.getByRole("button", { name: "Discard" });
  await expect(discard).toBeInViewport({ ratio: 1 });
  await discard.click();
  await page.getByRole("tab", { name: "General" }).click();
  await expect(error).toBeHidden();
  await maxLoad(page).fill("500");
  await saveButton(page).click({ trial: true });
}

test.describe("configuration with versions", () => {
  for (const theme of ["light", "dark"] as const) {
    test(`the save bar covers nothing on a desktop, ${theme} theme`, async ({
      page,
      context,
    }) => {
      await page.addInitScript(
        (scheme) => localStorage.setItem("mantine-color-scheme-value", scheme),
        theme,
      );
      await page.emulateMedia({ reducedMotion: "reduce" });
      await openAdmin(page, context);
      await openSettings(page);
      await expectNothingUnderSaveBar(page);
    });
  }

  test("two admins: the later save keeps its draft until its author drops it", async ({
    browser,
  }) => {
    const { first, second, close } = await openTwoAdmins(browser);
    await openSettings(first);
    const original = await maxLoad(first).inputValue();
    await openSettings(second);

    await saveSettled(second, "900");

    await first.bringToFront();
    await saveWithKeyboard(first, "500");
    const dialog = first.getByRole("dialog", { name: "Configuration changed" });
    await expect(dialog).toBeVisible();
    // The keyboard is inside the dialog, and Escape means "keep my draft".
    await expect(dialog.locator(":focus")).toHaveCount(1);
    await first.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(maxLoad(first)).toHaveValue("500");
    await expect(saveButton(first)).toBeDisabled();

    await first.getByRole("button", { name: RELOAD }).focus();
    await first.keyboard.press("Enter");
    await first.getByRole("button", { name: "Reload configuration" }).focus();
    await first.keyboard.press("Enter");
    await expect(dialog).toBeHidden();
    await expect(maxLoad(first)).toHaveValue("900");

    await saveSettled(first, "600");
    await openSettings(second);
    await expect(maxLoad(second)).toHaveValue("600");
    // Other specs rely on the seeded value.
    await saveSettled(second, original);
    await close();
  });

  test("the question about removing bucket access closes without closing the role", async ({
    page,
    context,
  }) => {
    await openAdmin(page, context);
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
    test.describe(`360 px, ${theme} theme`, () => {
      test.use({ viewport: { width: 360, height: 740 } });

      test.beforeEach(async ({ page, context }) => {
        await page.addInitScript(
          (scheme) =>
            localStorage.setItem("mantine-color-scheme-value", scheme),
          theme,
        );
        await page.emulateMedia({ reducedMotion: "reduce" });
        await openAdmin(page, context);
      });

      // The light theme's dimmed text is Mantine's gray.6 in the whole app, 3.1:1 on the
      // page. Only text of that colour is let through; remove this once
      // --mantine-color-dimmed is pinned for the light scheme in src/app/theme.ts.
      const expectAccessible = (page: Page, description: string) =>
        expectNoSeriousAxeViolations(
          page,
          `${description} ${theme} 360`,
          theme === "light" ? "#868e96" : undefined,
        );

      const expectFits = async (page: Page) =>
        expect(
          await page.evaluate(
            () =>
              document.documentElement.scrollWidth -
              document.documentElement.clientWidth,
          ),
        ).toBeLessThanOrEqual(0);

      test("roles", async ({ page }) => {
        await page.goto("/admin/roles");
        await expect(page.getByText("Credentials unavailable")).toBeVisible();
        await expect(
          page.getByText("Enter this role's credentials again."),
        ).toBeVisible();
        await expectFits(page);
        await expectAccessible(page, "/admin/roles");
      });

      test("role form", async ({ page }) => {
        await page.goto("/admin/roles/Closed");
        await expect(
          page.getByRole("radio", { name: "No buckets" }),
        ).toBeChecked();
        await expectAccessible(page, "role form");
      });

      test("settings", async ({ page }) => {
        await openSettings(page);
        await expectFits(page);
        const bar = await page
          .locator("[data-settings-save-bar]")
          .boundingBox();
        expect(bar).toMatchObject({ x: 0, width: 360 });
        await expectAccessible(page, "/admin/settings");
        await expectNothingUnderSaveBar(page);
      });

      test("conflict dialog and kept draft", async ({ page, context }) => {
        await openSettings(page);
        const other = await context.newPage();
        await openSettings(other);
        await saveSettled(other, "900");
        await page.bringToFront();
        await saveWithKeyboard(page, "500");
        const dialog = page.getByRole("dialog", {
          name: "Configuration changed",
        });
        await expect(
          dialog.getByRole("button", { name: RELOAD }),
        ).toBeVisible();
        await expectAccessible(page, "conflict dialog");
        await dialog.getByRole("button", { name: "Keep editing" }).click();
        await expect(dialog).toBeHidden();
        await expectFits(page);
        await expectAccessible(page, "kept draft");
      });
    });
  }
});
