import { test, expect } from "./fixtures";
import { loginAs, uniqueId } from "./helpers";

test("onboarding required redirect", async ({ page, testEnv }) => {
  const { fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.onboarding, /\/ui\/onboarding$/);
});

test("onboarding password validation", async ({ page, testEnv }) => {
  const { fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.onboarding, /\/ui\/onboarding$/);

  await page.getByLabel("New password").fill(" ");
  await page.getByLabel("Confirm password").fill(" ");
  await page.getByRole("button", { name: "Update password" }).click();
  await expect(page).toHaveURL(
    new RegExp("/ui/onboarding\\?error=Password%20is%20required$")
  );

  const mismatched = `new-password-${uniqueId()}`;
  await page.getByLabel("New password").fill(mismatched);
  await page.getByLabel("Confirm password").fill("different-password");
  await page.getByRole("button", { name: "Update password" }).click();
  await expect(page).toHaveURL(
    new RegExp("/ui/onboarding\\?error=Passwords%20do%20not%20match$")
  );
});

test("onboarding success", async ({ page, testEnv }) => {
  const { fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.onboardingSuccess, /\/ui\/onboarding$/);

  const newPassword = `fresh-password-${uniqueId()}`;
  await page.getByLabel("New password").fill(newPassword);
  await page.getByLabel("Confirm password").fill(newPassword);
  await page.getByRole("button", { name: "Update password" }).click();

  await expect(page).toHaveURL(
    new RegExp("/ui/projects\\?notice=Password%20updated$")
  );
  await expect(
    page.getByRole("heading", { name: "Your projects" })
  ).toBeVisible();
});
