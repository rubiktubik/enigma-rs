import { test, expect } from "./fixtures";
import { addMember, loginAs } from "./helpers";

test("members list page", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await page.goto(`${baseUrl}/ui/projects/${fixtures.project.slug}/members`);

  await expect(
    page.getByRole("heading", { name: "Members", level: 1 }),
  ).toBeVisible();
  await expect(
    page.getByRole("cell", { name: fixtures.admin.email }),
  ).toBeVisible();
});

test("add member", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await addMember(
    page,
    baseUrl,
    fixtures.project.slug,
    fixtures.memberAdd.email,
    "reader",
  );

  await expect(page.getByText("Member added")).toBeVisible();
  await expect(page.getByText(fixtures.memberAdd.email)).toBeVisible();
});

test("update member role", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await addMember(
    page,
    baseUrl,
    fixtures.project.slug,
    fixtures.memberUpdate.email,
    "reader",
  );

  const row = page.locator("tbody tr").filter({
    hasText: fixtures.memberUpdate.email,
  });
  await row.getByRole("combobox").selectOption("maintainer");
  await row.getByRole("button", { name: "Update" }).click();

  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.project.slug}/members\\?notice=Member%20updated$`,
    ),
  );
  await expect(row.getByRole("combobox")).toHaveValue("maintainer");
});

test("remove member", async ({ page, testEnv }) => {
  const { baseUrl, fixtures } = testEnv;

  await loginAs(page, testEnv, fixtures.admin);
  await addMember(
    page,
    baseUrl,
    fixtures.project.slug,
    fixtures.memberRemove.email,
    "reader",
  );

  const row = page.locator("tbody tr").filter({
    hasText: fixtures.memberRemove.email,
  });
  await row.getByRole("button", { name: "Remove" }).click();

  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${fixtures.project.slug}/members\\?notice=Member%20removed$`,
    ),
  );
  await expect(page.locator("tbody")).not.toContainText(
    fixtures.memberRemove.email,
  );
});
