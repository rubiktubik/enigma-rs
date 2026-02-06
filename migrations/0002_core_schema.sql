CREATE EXTENSION IF NOT EXISTS "citext";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE projects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug text NOT NULL UNIQUE,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email citext NOT NULL UNIQUE,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz NULL
);

CREATE TABLE project_members (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id),
    CONSTRAINT project_members_role_check
        CHECK (role IN ('owner', 'maintainer', 'reader', 'eso_reader'))
);

CREATE TABLE api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    created_by uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    token_hash bytea NOT NULL,
    scopes text[] NOT NULL,
    expires_at timestamptz NULL,
    last_used_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE secrets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    env text NOT NULL,
    path text NOT NULL,
    key text NOT NULL,
    latest_version int NOT NULL DEFAULT 0,
    deleted_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX secrets_unique_active
    ON secrets (project_id, env, path, key)
    WHERE deleted_at IS NULL;

CREATE TABLE secret_versions (
    secret_id uuid NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version int NOT NULL,
    ciphertext bytea NOT NULL,
    nonce bytea NOT NULL,
    enc_dek bytea NOT NULL,
    dek_nonce bytea NOT NULL,
    algo text NOT NULL,
    kek_id text NOT NULL,
    created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (secret_id, version)
);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    actor_type text NOT NULL,
    actor_id uuid NOT NULL,
    action text NOT NULL,
    target_type text NOT NULL,
    target_id uuid NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT audit_events_actor_type_check
        CHECK (actor_type IN ('user', 'api_key')),
    CONSTRAINT audit_events_target_type_check
        CHECK (target_type IN ('secret', 'project', 'apikey', 'member'))
);

CREATE INDEX secrets_project_env_path_idx
    ON secrets (project_id, env, path);

CREATE INDEX secret_versions_secret_version_desc_idx
    ON secret_versions (secret_id, version DESC);

CREATE INDEX audit_events_project_occurred_desc_idx
    ON audit_events (project_id, occurred_at DESC);
