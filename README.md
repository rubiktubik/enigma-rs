# enigma-rs

Minimal secrets service with a Datastar UI.

## Run the server

1) Start Postgres and set required env vars:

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

```bash
export DATABASE_URL="postgres://postgres:postgres@localhost:5432/enigma"
export KEK_CURRENT_ID="dev"
export KEK_CURRENT_B64="$(openssl rand -base64 32)"
```

Optional env vars:

```bash
export HTTP_BIND="0.0.0.0:8080"
export LOG_LEVEL="info"
export ENVIRONMENTS="dev,staging,prod"
```

2) Run the server (migrations run automatically on startup):

```bash
cargo run
```

You should see a log line like `listening on 0.0.0.0:8080`.

## View the UI

Open `http://localhost:8080/ui/login` in your browser.

### Bootstrap data (first login)

You need at least one user and one project in the database. Passwords are stored as Argon2id hashes. Use any Argon2id tool to generate the hash, then insert rows like:

```sql
INSERT INTO projects (slug, name) VALUES ('demo', 'Demo');
INSERT INTO users (email, password_hash) VALUES ('admin@example.com', '<argon2id-hash>');
INSERT INTO project_members (project_id, user_id, role)
SELECT p.id, u.id, 'owner'
FROM projects p, users u
WHERE p.slug = 'demo' AND u.email = 'admin@example.com';
```

Once those records exist, sign in via the UI and navigate to the project.
