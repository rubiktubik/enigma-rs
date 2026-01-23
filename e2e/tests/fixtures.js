const base = require("@playwright/test");
const { startTestEnvironment } = require("../utils/testEnv");

const test = base.test.extend({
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

module.exports = {
  test,
  expect: base.expect,
};
