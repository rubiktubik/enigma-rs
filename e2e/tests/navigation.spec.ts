import { test, expect } from "./fixtures";
import { loginAs, DEFAULT_ENV } from "./helpers";

test("active navigation highlights per page", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);

  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets`,
  );
  await expect(
    page.locator(".nav-link.active", { hasText: "Secrets" }),
  ).toBeVisible();

  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/members`);
  await expect(
    page.locator(".nav-link.active", { hasText: "Members" }),
  ).toBeVisible();

  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/api-keys`);
  await expect(
    page.locator(".nav-link.active", { hasText: "API Keys" }),
  ).toBeVisible();

  await page.goto(`${baseUrl}/ui/admin`);
  await expect(
    page.locator(".nav-link.active", { hasText: "Admin" }),
  ).toBeVisible();
});

test("project switcher works", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(
    `${baseUrl}/ui/projects/${fixtures.project.slug}/envs/${DEFAULT_ENV}/secrets`,
  );

  await page.getByLabel("Project").selectOption({
    label: fixtures.secondaryProject.name,
  });

  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.secondaryProject.slug}/envs/${DEFAULT_ENV}/secrets$`,
    ),
  );
});
