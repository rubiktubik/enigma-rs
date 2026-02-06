import { test, expect } from "./fixtures";
import { loginAs, uniqueId } from "./helpers";

test("admin page access control", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.user);
  await page.goto(`${baseUrl}/ui/admin`);

  await expect(
    page.locator(".banner.danger", { hasText: "admin access required" }),
  ).toBeVisible();
});

test("admin creates user", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const email = `user-${uniqueId()}@example.com`;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/admin`);

  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Temporary password").fill("TempPass-123");
  await page.getByRole("button", { name: "Create user" }).click();

  await expect(page.getByText("User created")).toBeVisible();
});

test("admin creates project", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;
  const unique = uniqueId();
  const slug = `proj-${unique}`;
  const name = `Project ${unique}`;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/admin`);

  await page.getByLabel("Project slug").fill(slug);
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Create project" }).click();

  await expect(page.getByText("Project created")).toBeVisible();
  await page.goto(`${baseUrl}/ui/projects`);
  await expect(page.getByRole("link", { name })).toBeVisible();
});

test("admin assigns member", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/admin`);

  const assignForm = page.locator('form[action="/ui/admin/members"]');
  await expect(assignForm).toBeVisible();
  await assignForm
    .getByRole("combobox", { name: "Project" })
    .selectOption(fixtures.project.slug);
  await assignForm
    .getByRole("combobox", { name: "User" })
    .selectOption(fixtures.memberAssign.email);
  await assignForm
    .getByRole("combobox", { name: "Role" })
    .selectOption("reader");
  await assignForm.getByRole("button", { name: "Assign member" }).click();

  await expect(page.getByText("Member assigned")).toBeVisible();

  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/members`);
  await expect(page.getByText(fixtures.memberAssign.email)).toBeVisible();
});
