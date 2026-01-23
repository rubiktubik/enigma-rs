E2E tests for Enigma Secret Server (Playwright + TypeScript).

Quick start:
- cd e2e
- npm install
- npx playwright install --with-deps
- npm test

The test harness spins up Postgres via Testcontainers, starts the Rust server,
seeds a test admin + project, and runs Playwright against the live UI.
