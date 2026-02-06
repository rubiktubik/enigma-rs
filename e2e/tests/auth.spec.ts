import { test, expect } from "./fixtures";
import { login, loginAs } from "./helpers";

test("login failure shows error notice", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await page.goto(`${baseUrl}/ui/login`);
  await page.getByLabel("Email").fill(fixtures.admin.email);
  await page.getByLabel("Password").fill("wrong-password");
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page).toHaveURL(
    new RegExp("/ui/login\\?error=Invalid%20credentials$")
  );
  await expect(page.getByText("Invalid credentials")).toBeVisible();
});

test("logout ends session", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(
    new RegExp("/ui/login\\?notice=Signed%20out$")
  );

  await page.goto(`${baseUrl}/ui/projects`);
  await expect(page).toHaveURL(/\/ui\/login$/);
});

test("index redirects correctly", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await page.goto(`${baseUrl}/`);
  await expect(page).toHaveURL(/\/ui\/login$/);

  await login(page, baseUrl, fixtures.admin.email, fixtures.admin.password);
  await page.goto(`${baseUrl}/`);
  await expect(page).toHaveURL(/\/ui\/projects$/);
});
