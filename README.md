# enigma-rs

Minimal secrets service with a Web-UI. Store project secrets in Postgres, encrypt them at rest, and manage them through a simple web interface.

## What this project does

- Provides a small HTTP service for storing and retrieving project secrets.
- Encrypts each secret with a per-secret DEK, wrapped by a KEK that you control.
- Ships with a built-in web UI for logging in and managing projects/secrets.
- Runs database migrations automatically on startup.

## Getting started

### Prerequisites

- Rust toolchain (stable)
- Postgres 14+ (or run the provided helper container)
- `openssl` (for generating KEKs)

### 1) Start Postgres

If you want a quick local Postgres container, use the helper script:

```bash
./scripts/postgres.sh up
```

To remove it when you're done:

```bash
./scripts/postgres.sh down
```

Optional overrides:

```bash
POSTGRES_PASSWORD=secret PORT=5433 ./scripts/postgres.sh up
```

### 2) Configure required environment variables

```bash
export DATABASE_URL="postgres://postgres:postgres@localhost:5432/enigma"
export KEK_CURRENT_ID="dev"
export KEK_CURRENT_B64="$(openssl rand -base64 32)"
```

Optional environment variables:

```bash
export HTTP_BIND="0.0.0.0:8080"
export LOG_LEVEL="info"
export ENVIRONMENTS="dev,staging,prod"
```

### 3) Run the server

Migrations run automatically on startup.

```bash
cargo run
```

You should see a log line like `listening on 0.0.0.0:8080`.

### 4) Open the UI

Open `http://localhost:8080/ui/login` in your browser.

## Bootstrap admin (first login)

The server can bootstrap an initial admin user automatically. Set `ADMIN_EMAIL` before starting the server; if no admin user exists, it will create one and print a temporary password to the logs.

```bash
export ADMIN_EMAIL="admin@example.com"
```

Start the server and look for a log line like:

```text
bootstrap admin created; temporary password: <generated-password>
```

Use that email/password to sign in. The account is created with `must_change_password = true`, so change the password after logging in.

## Create your first project

After logging in (and updating your password), open the admin page at `http://localhost:8080/ui/admin`.
From there you can:

- Create a project (slug + name).
- Create additional users with temporary passwords.
- Assign users to projects with the desired role.

Once a project exists and you have access, it will appear under `http://localhost:8080/ui/projects`.

## Create your first secret

1) Open `http://localhost:8080/ui/projects` and click your project card.
2) Choose an environment (from `ENVIRONMENTS`, default: `dev,staging,prod`).
3) Click “New secret”.
4) Fill in:
   - **Path** (folder-like namespace, e.g. `apps/payments`)
   - **Key** (leaf key under the path, e.g. `DATABASE_URL`)
   - **Value** (the secret value)

After saving, you’ll land on the secret detail page for that env/path/key.

## Key rotation

Secrets are envelope-encrypted with a per-secret DEK, and the DEK is wrapped by the KEK identified by `kek_id`. On decrypt, the server looks up that `kek_id` in the KEK store, so you must keep the old KEK available after rotation.

Notes:

- `KEK_CURRENT_B64` must be a base64-encoded 32-byte key. Keep it stable across restarts if you want to read existing secrets.
- Encryption always uses the current key (`KEK_CURRENT_ID` + `KEK_CURRENT_B64`).
- Decryption will succeed as long as the key for the stored `kek_id` is available via current or old KEKs.

Rotation steps:

1) Pick a new key and set it as current:

```bash
export KEK_CURRENT_ID="k2"
export KEK_CURRENT_B64="<base64-32-bytes>"
```

2) Provide the old key(s) so existing secrets can still decrypt. Either:

```bash
export KEK_OLD_KEYS_B64='[{"id":"k1","b64":"<base64-32-bytes>"}]'
```

or per-key env vars:

```bash
export KEK_OLD_k1_B64="<base64-32-bytes>"
```

3) Restart the server. New secrets are encrypted with `k2`, existing ones continue to decrypt with `k1`.
