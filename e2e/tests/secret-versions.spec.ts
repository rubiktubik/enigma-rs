import { test, expect } from "./fixtures";
import { createSecret, loginAs, uniqueId, DEFAULT_ENV } from "./helpers";

test("versions list", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const path = `apps-${unique}`;
  const key = `DATABASE_URL_${unique}`;
  const value = `secret-value-${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path,
    key,
    value,
  });

  await page.getByLabel("Update value").fill(`updated-${unique}`);
  await page.getByRole("button", { name: "Create new version" }).click();
  await expect(page).toHaveURL(new RegExp("\\?notice=Secret%20updated$"));

  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets/${path}/${key}/versions`,
  );

  await expect(page.getByRole("link", { name: "v1" })).toBeVisible();
  await expect(page.getByRole("link", { name: "v2" })).toBeVisible();
});

test("version detail", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const path = `apps-${unique}`;
  const key = `DATABASE_URL_${unique}`;
  const value = `secret-value-${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path,
    key,
    value,
  });

  await page.getByLabel("Update value").fill(`updated-${unique}`);
  await page.getByRole("button", { name: "Create new version" }).click();
  await expect(page).toHaveURL(new RegExp("\\?notice=Secret%20updated$"));

  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets/${path}/${key}/versions/1`,
  );

  await expect(page.getByText("Version v1")).toBeVisible();
  await expect(page.locator("textarea.secret-value")).toHaveValue(value);
});
