import { test, expect } from "./fixtures";
import { loginAs, uniqueId } from "./helpers";

test("api keys list page", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/api-keys`);

  await expect(page.getByRole("heading", { name: "API keys" })).toBeVisible();
  await expect(page.locator("table")).toBeVisible();
});

test("create API key", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const keyName = `deploy-${uniqueId()}`;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/api-keys`);
  await page.getByLabel("Name").fill(keyName);
  await page.getByLabel("secrets:read").check();
  await page.getByRole("button", { name: "Generate token" }).click();

  await expect(page.locator("[data-token]")).toBeVisible();
  await expect(page.locator("[data-token] code")).toHaveText(
    /[a-z0-9A-Z]{8}-[a-z0-9A-Z]{4}-[a-z0-9A-Z]{4}-[a-z0-9A-Z]{4}-[a-z0-9A-Z]{12}\..+_.+-.+/,
  );
});

test("revoke API key", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const keyName = `revoke-${uniqueId()}`;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/api-keys`);
  await page.getByLabel("Name").fill(keyName);
  await page.getByLabel("secrets:read").check();
  await page.getByRole("button", { name: "Generate token" }).click();

  await expect(page.locator("[data-token]")).toBeVisible();
  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/api-keys`);

  const row = page.locator("tbody tr").filter({ hasText: keyName });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Revoke" }).click();

  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.project.slug}/api-keys\\?notice=Key%20revoked$`,
    ),
  );
  await expect(page.locator("tbody")).not.toContainText(keyName);
});
