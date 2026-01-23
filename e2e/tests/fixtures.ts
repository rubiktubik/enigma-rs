import { test as base, expect } from "@playwright/test";
import { startTestEnvironment, type TestEnvironment } from "../utils/testEnv";

type Fixtures = {
  testEnv: TestEnvironment;
};

const test = base.extend<Fixtures>({
  testEnv: [
    async ({}, use) => {
      const env = await startTestEnvironment();
      try {
        await use(env);
      } finally {
        await env.teardown();
      }
    },
    { scope: "worker" },
  ],
});

export { test, expect };
