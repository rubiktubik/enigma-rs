import { PostgreSqlContainer } from "@testcontainers/postgresql";
import argon2 from "argon2";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import getPort from "get-port";
import { Client } from "pg";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..", "..");

type Fixtures = {
  admin: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  project: {
    id: string;
    slug: string;
    name: string;
  };
};

export type TestEnvironment = {
  baseUrl: string;
  dbUrl: string;
  fixtures: Fixtures;
  teardown: () => Promise<void>;
};

async function waitForHttpOk(url: string, timeoutMs = 30_000) {
  const start = Date.now();
  let lastError: Error | undefined;
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        return;
      }
      lastError = new Error(`unexpected status ${res.status}`);
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw lastError || new Error("timeout waiting for server");
}

async function seedDatabase(dbUrl: string, fixtures: Fixtures) {
  const client = new Client({ connectionString: dbUrl });
  await client.connect();
  try {
    const passwordHash = await argon2.hash(fixtures.admin.password);
    await client.query(
      "INSERT INTO users (id, email, password_hash, is_admin, must_change_password) VALUES ($1, $2, $3, $4, $5)",
      [
        fixtures.admin.id,
        fixtures.admin.email,
        passwordHash,
        fixtures.admin.isAdmin,
        fixtures.admin.mustChangePassword,
      ],
    );

    await client.query(
      "INSERT INTO projects (id, slug, name) VALUES ($1, $2, $3)",
      [fixtures.project.id, fixtures.project.slug, fixtures.project.name],
    );
  } finally {
    await client.end();
  }
}

async function startServer(env: NodeJS.ProcessEnv) {
  const server = spawn("cargo", ["run", "--quiet"], {
    cwd: ROOT_DIR,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let exited = false;
  const exitPromise = new Promise((resolve) => {
    server.on("exit", (code) => {
      exited = true;
      resolve(code);
    });
  });

  const kill = async () => {
    if (exited) {
      return;
    }
    server.kill("SIGTERM");
    const timeout = new Promise((resolve) =>
      setTimeout(resolve, 5_000, "timeout"),
    );
    const result = await Promise.race([exitPromise, timeout]);
    if (result === "timeout") {
      server.kill("SIGKILL");
    }
  };

  return { server, kill };
}

export async function startTestEnvironment(): Promise<TestEnvironment> {
  const container = await new PostgreSqlContainer("postgres:16-alpine")
    .withDatabase("enigma")
    .withUsername("enigma")
    .withPassword("enigma")
    .start();

  const dbUrl = container.getConnectionUri();
  const port = await getPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const kekBytes = crypto.randomBytes(32).toString("base64");

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    DATABASE_URL: dbUrl,
    HTTP_BIND: `127.0.0.1:${port}`,
    LOG_LEVEL: "warn",
    KEK_CURRENT_ID: "test-kek",
    KEK_CURRENT_B64: kekBytes,
  };

  const fixtures: Fixtures = {
    admin: {
      id: crypto.randomUUID(),
      email: "admin@example.com",
      password: "test-password-123",
      isAdmin: true,
      mustChangePassword: false,
    },
    project: {
      id: crypto.randomUUID(),
      slug: "acme",
      name: "Acme",
    },
  };

  const { kill } = await startServer(env);
  await waitForHttpOk(`${baseUrl}/healthz`);
  await seedDatabase(dbUrl, fixtures);

  const teardown = async () => {
    await kill();
    await container.stop();
  };

  return {
    baseUrl,
    dbUrl,
    fixtures,
    teardown,
  };
}
