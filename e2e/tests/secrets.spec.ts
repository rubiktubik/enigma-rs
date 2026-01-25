import { test, expect } from "./fixtures";
import { createSecret, loginAs, uniqueId, DEFAULT_ENV } from "./helpers";

test("secrets list page loads", async ({ page, testEnv }) => {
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

  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets`,
  );
  const row = page.locator("tbody tr").filter({ hasText: path });
  await expect(row).toContainText(key);
});

test("filter by path/key", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const targetPath = `apps-${unique}`;
  const targetKey = `DATABASE_URL_${unique}`;
  const otherPath = `services-${unique}`;
  const otherKey = `API_KEY_${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path: targetPath,
    key: targetKey,
    value: `value-${unique}`,
  });
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path: otherPath,
    key: otherKey,
    value: `value-${unique}-other`,
  });

  const query = new URLSearchParams({
    path: targetPath,
    key: "DATABASE",
  });
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets?${query.toString()}`,
  );

  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText(targetPath);
  await expect(rows.first()).toContainText(targetKey);
});

test("invalid environment blocked", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/invalid/secrets`,
  );

  await expect(
    page.locator(".banner.danger", { hasText: "invalid environment" }),
  ).toBeVisible();
});

test("new secret page renders", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets/new`,
  );

  await expect(
    page.getByRole("heading", { name: "Create secret" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Create secret" }),
  ).toBeVisible();
});

test("create secret success", async ({ page, testEnv }) => {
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

  await expect(
    page.getByRole("heading", { name: `${path} / ${key}` }),
  ).toBeVisible();
  await expect(page.locator("textarea.secret-value")).toHaveValue(value);
});

test("create secret validation errors", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets/new`,
  );

  await page.evaluate(() => {
    const selectors = [
      'input[name="path"]',
      'input[name="key"]',
      'textarea[name="value"]',
    ];
    for (const selector of selectors) {
      const el = document.querySelector(selector);
      if (el) {
        el.removeAttribute("required");
      }
    }
  });

  await page.getByRole("button", { name: "Create secret" }).click();

  await expect(
    page.locator(".banner.danger", { hasText: "path and key are required" }),
  ).toBeVisible();
});

test("view secret detail", async ({ page, testEnv }) => {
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

  await expect(page.getByText("Latest version v1")).toBeVisible();
  await expect(page.getByRole("link", { name: "v1" })).toBeVisible();
  await expect(page.locator("textarea.secret-value")).toHaveValue(value);
});

test("update secret value", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const path = `apps-${unique}`;
  const key = `DATABASE_URL_${unique}`;
  const value = `secret-value-${unique}`;
  const updatedValue = `secret-updated-${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path,
    key,
    value,
  });

  await page.getByLabel("Update value").fill(updatedValue);
  await page.getByRole("button", { name: "Create new version" }).click();
  await expect(page).toHaveURL(
    new RegExp("\\?notice=Secret%20updated$")
  );

  await expect(page.getByText("Latest version v2")).toBeVisible();
  await expect(page.locator("textarea.secret-value")).toHaveValue(updatedValue);
  await expect(page.getByRole("link", { name: "v2" })).toBeVisible();
});

test("delete secret", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const path = `apps-${unique}`;
  const key = `DATABASE_URL_${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await createSecret(page, baseUrl, fixtures.project.slug, DEFAULT_ENV, {
    path,
    key,
    value: `secret-value-${unique}`,
  });

  await page.getByRole("button", { name: "Delete secret" }).click();
  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets\\?notice=Secret%20deleted$`,
    ),
  );

  await expect(page.locator("tbody")).not.toContainText(path);
});
