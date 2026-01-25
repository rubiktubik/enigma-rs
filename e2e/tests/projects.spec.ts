import { test, expect } from "./fixtures";
import { loginAs, DEFAULT_ENV } from "./helpers";

test("projects page shows cards", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects`);

  const card = page.getByRole("link", { name: fixtures.project.name });
  await expect(card).toBeVisible();
  await expect(card).toContainText(fixtures.project.slug);
});

test("project card routes to default env secrets", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects`);
  await page.getByRole("link", { name: fixtures.project.name }).click();

  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets$`,
    ),
  );
});
