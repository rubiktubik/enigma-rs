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
  user: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  onboarding: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  onboardingSuccess: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  memberAdd: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  memberUpdate: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  memberRemove: {
    id: string;
    email: string;
    password: string;
    isAdmin: boolean;
    mustChangePassword: boolean;
  };
  memberAssign: {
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
  secondaryProject: {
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
    const users = [
      fixtures.admin,
      fixtures.user,
      fixtures.onboarding,
      fixtures.onboardingSuccess,
      fixtures.memberAdd,
      fixtures.memberUpdate,
      fixtures.memberRemove,
      fixtures.memberAssign,
    ];

    for (const user of users) {
      const passwordHash = await argon2.hash(user.password);
      await client.query(
        "INSERT INTO users (id, email, password_hash, is_admin, must_change_password) VALUES ($1, $2, $3, $4, $5)",
        [
          user.id,
          user.email,
          passwordHash,
          user.isAdmin,
          user.mustChangePassword,
        ],
      );
    }

    await client.query(
      "INSERT INTO projects (id, slug, name) VALUES ($1, $2, $3)",
      [fixtures.project.id, fixtures.project.slug, fixtures.project.name],
    );
    await client.query(
      "INSERT INTO projects (id, slug, name) VALUES ($1, $2, $3)",
      [
        fixtures.secondaryProject.id,
        fixtures.secondaryProject.slug,
        fixtures.secondaryProject.name,
      ],
    );

    await client.query(
      "INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, $3)",
      [fixtures.project.id, fixtures.admin.id, "owner"],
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
    user: {
      id: crypto.randomUUID(),
      email: "user@example.com",
      password: "user-password-123",
      isAdmin: false,
      mustChangePassword: false,
    },
    onboarding: {
      id: crypto.randomUUID(),
      email: "onboarding@example.com",
      password: "onboarding-password-123",
      isAdmin: false,
      mustChangePassword: true,
    },
    onboardingSuccess: {
      id: crypto.randomUUID(),
      email: "onboarding-success@example.com",
      password: "onboarding-success-123",
      isAdmin: false,
      mustChangePassword: true,
    },
    memberAdd: {
      id: crypto.randomUUID(),
      email: "member-add@example.com",
      password: "member-add-123",
      isAdmin: false,
      mustChangePassword: false,
    },
    memberUpdate: {
      id: crypto.randomUUID(),
      email: "member-update@example.com",
      password: "member-update-123",
      isAdmin: false,
      mustChangePassword: false,
    },
    memberRemove: {
      id: crypto.randomUUID(),
      email: "member-remove@example.com",
      password: "member-remove-123",
      isAdmin: false,
      mustChangePassword: false,
    },
    memberAssign: {
      id: crypto.randomUUID(),
      email: "member-assign@example.com",
      password: "member-assign-123",
      isAdmin: false,
      mustChangePassword: false,
    },
    project: {
      id: crypto.randomUUID(),
      slug: "acme",
      name: "Acme",
    },
    secondaryProject: {
      id: crypto.randomUUID(),
      slug: "bravo",
      name: "Bravo",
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
