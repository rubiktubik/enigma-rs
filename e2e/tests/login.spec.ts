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
