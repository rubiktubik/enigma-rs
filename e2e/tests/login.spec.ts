import { test, expect } from "./fixtures";

test("login redirects to projects", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await page.goto(`${baseUrl}/ui/login`);
  await page.getByLabel("Email").fill(fixtures.admin.email);
  await page.getByLabel("Password").fill(fixtures.admin.password);
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page).toHaveURL(/\/ui\/projects$/);
  await expect(
    page.getByRole("heading", { name: "Your projects" }),
  ).toBeVisible();
});

test("admin can create a project", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const uniqueId = Date.now();
  const slug = `e2e-${uniqueId}`;
  const name = `E2E ${uniqueId}`;

  await page.goto(`${baseUrl}/ui/login`);
  await page.getByLabel("Email").fill(fixtures.admin.email);
  await page.getByLabel("Password").fill(fixtures.admin.password);
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page).toHaveURL(/\/ui\/projects$/);
  await page.getByRole("link", { name: "Admin", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/admin/);

  await page.getByLabel("Project slug").fill(slug);
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Create project" }).click();

  await expect(page.getByText("Project created")).toBeVisible();
  await page.goto(`${baseUrl}/ui/projects`);
  await expect(
    page.getByRole("heading", { name: "Your projects" }),
  ).toBeVisible();
  const projectCard = page.getByRole("link", { name });
  await expect(projectCard).toContainText(slug);
});
