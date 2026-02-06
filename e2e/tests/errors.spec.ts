import { test, expect } from "./fixtures";
import { loginAs, uniqueId, DEFAULT_ENV } from "./helpers";

test("missing/invalid CSRF token", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets/new`,
  );

  await page.getByLabel("Path").fill(`apps-${unique}`);
  await page.getByLabel("Key").fill(`DATABASE_URL_${unique}`);
  await page.getByLabel("Value").fill(`secret-${unique}`);

  await page.evaluate(() => {
    const input = document.querySelector('input[name="csrf_token"]') as
      | HTMLInputElement
      | null;
    if (input) {
      input.value = "invalid-token";
      input.setAttribute("value", "invalid-token");
    }
  });

  await page.getByRole("button", { name: "Create secret" }).click();

  await expect(
    page.locator(".banner.danger", { hasText: "invalid csrf token" }),
  ).toBeVisible();
});

test("unauthorized access", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/members`);
  await expect(page).toHaveURL(/\/ui\/login$/);
});
