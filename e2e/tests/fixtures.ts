import { test as base, expect } from "@playwright/test";
import { startTestEnvironment, type TestEnvironment } from "../utils/testEnv";

type WorkerFixtures = {
  testEnv: TestEnvironment;
};

const test = base.extend<{}, WorkerFixtures>({
  testEnv: [
    async ({ browserName }, use) => {
      void browserName;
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
