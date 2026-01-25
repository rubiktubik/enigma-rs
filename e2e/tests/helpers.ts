import { expect, type Page } from "@playwright/test";
import type { TestEnvironment } from "../utils/testEnv";

export const DEFAULT_ENV = "dev";

export type UserFixture = TestEnvironment["fixtures"]["admin"];

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export async function login(
  page: Page,
  baseUrl: string,
  email: string,
  password: string,
  expectedUrl: RegExp = /\/ui\/projects$/,
) {
  await page.goto(`${baseUrl}/ui/login`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(expectedUrl);
}

export async function loginAs(
  page: Page,
  testEnv: TestEnvironment,
  user: UserFixture,
  expectedUrl?: RegExp,
) {
  const { baseUrl } = testEnv;
  await login(page, baseUrl, user.email, user.password, expectedUrl);
}

export async function createSecret(
  page: Page,
  baseUrl: string,
  project: string,
  env: string,
  payload: { path: string; key: string; value: string },
) {
  await page.goto(
    `${baseUrl}/ui/projects/${project}/envs/${env}/secrets/new`,
  );
  await page.getByLabel("Path").fill(payload.path);
  await page.getByLabel("Key").fill(payload.key);
  await page.getByLabel("Value").fill(payload.value);
  await page.getByRole("button", { name: "Create secret" }).click();

  const path = escapeRegExp(payload.path);
  const key = escapeRegExp(payload.key);
  await expect(page).toHaveURL(
    new RegExp(
      `/ui/projects/${project}/envs/${env}/secrets/${path}/${key}\\?notice=Secret%20created$`,
    ),
  );
}

export async function addMember(
  page: Page,
  baseUrl: string,
  project: string,
  email: string,
  role: string,
) {
  await page.goto(`${baseUrl}/ui/projects/${project}/members`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Role").selectOption(role);
  await page.getByRole("button", { name: "Add member" }).click();
  await expect(page).toHaveURL(
    new RegExp(`/ui/projects/${project}/members\\?notice=Member%20added$`),
  );
}

export function uniqueId() {
  return `${Date.now()}-${Math.floor(Math.random() * 10_000)}`;
}
