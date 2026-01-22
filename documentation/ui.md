## UI Refactor Plan (src/ui.rs -> separate crate)

### Goals
- Move UI logic into a dedicated crate while keeping public API small (`router()` plus any needed types).
- Make handlers, queries, and template rendering easier to read and maintain.
- Reduce coupling to core business logic and shared state by tightening boundaries.

### Current snapshot (src/ui.rs)
- Single file owns: router setup, handlers, HTML templates, SQL queries, crypto usage, auth/session helpers, RBAC checks, and utilities.
- Uses `AppState`, `AppError`, `Role`, `crypto`, `auth`, `rbac` directly.
- HTML templates are inline `format!` strings; repeated patterns across pages.
- SQL queries live alongside HTTP handlers and rendering logic.

### Key pain points
- **High coupling**: UI touches auth, crypto, RBAC, and DB directly.
- **Long, mixed concerns**: handlers do session checks, query logic, and HTML rendering in one function.
- **Hard to test**: no clear seams for unit tests (query functions and rendering are intertwined).
- **Duplication**: similar query patterns and HTML snippets repeated across pages.
- **Duplicate domain logic**: `src/secrets.rs` and `src/api_keys.rs` repeat membership/role checks, secret parsing, and token generation logic that also exists in `src/ui.rs`.

### Proposed architecture (new crate)
Create `crates/ui` (name suggestion: `enigma-ui`) as a library crate.

Public API (from `crates/ui/src/lib.rs`):
- `pub fn router(state: AppState) -> Router<AppState>` or `pub fn router() -> Router<AppState>`

Internal layout:
- `handlers/` (HTTP handlers; minimal logic, orchestration only)
- `services/` (DB queries and domain actions)
- `views/` (HTML templates, shared UI components, helpers)
- `forms/` (request payload structs + validation)
- `session/` (csrf, session access, cookie helpers)
- `util/` (escape_html, parse paths, small helpers)

Suggested module mapping from current `src/ui.rs`:
- Router + request handlers:
  - `router()` -> `ui::router`
  - `index`, `login_page`, `login_submit`, `logout_submit`
  - `projects_page`, `secrets_page`, `new_secret_page`, `create_secret_submit`
  - `secret_detail_page`, `secret_action_submit`
  - `members_page`, `member_add_submit`, `member_role_submit`, `member_remove_submit`
  - `api_keys_page`, `api_key_create_submit`, `api_key_delete_submit`
- Services (DB + domain behavior):
  - `session_user_id`, `load_user`, `list_projects`, `require_project_role`
  - `list_secrets`, `load_secret_latest`, `load_secret_version`, `list_versions`
  - `create_secret`, `update_secret`, `delete_secret`
  - `list_members`, `add_member`, `update_member_role`, `remove_member`
  - `list_api_keys`, `create_api_key`, `delete_api_key`
- Views (HTML):
  - `render_page`, `render_project_switcher`, `render_side_nav`
  - page-specific render helpers (`render_secret_detail`, `render_secret_versions`, `render_secret_version_detail`)
  - shared fragments: banners, table rows, forms, buttons
- Forms + validation:
  - all `*Form`, `ProjectQuery`, `SecretFilter`, `SecretPageQuery`
  - `validate_scopes`, `validate_csrf`, `parse_secret_rest`
- Utilities:
  - `escape_html`, `bytes_to_nonce`, `encrypted_from_row`, `generate_api_token`
  - constants: `CSRF_COOKIE`, `DATE_FORMAT`, `ALGO_NAME`

### Boundary decisions
To keep UI crate independent:
- **Option A (lightweight):** UI crate depends on `AppState`, `AppError`, `Role`, `crypto`, `auth`, `rbac` from the main crate via a shared `core` crate.
  - Create `crates/core` with `AppState`, `AppError`, `Role`, `crypto`, `auth`, `rbac`.
  - `enigma-ui` depends on `core`; server/binary depends on both.
- **Option B (minimal change):** keep main crate as the “core” and make `enigma-ui` depend on it.
  - Faster to implement, but ties UI crate to server crate and prevents reuse.

Decision: Option A (introduce `core` crate) for long-term maintainability.

Core should absorb shared domain logic currently duplicated across UI and API handlers:
- Project membership lookup and role checks.
- Secret path parsing (`parse_secret_rest`) + env validation helpers.
- Secret CRUD + versioning helpers used by both UI and API.
- API key generation + scope validation.

UI crate will be **library only**.

### Phased refactor plan
1. **Prepare the UI module split (in-place)**
   - Move `src/ui.rs` content into `src/ui/` submodules (router, handlers, services, views, forms).
   - Keep existing public API and behavior unchanged.
   - Add `mod ui;` with re-export of `router()`.
2. **Extract the new crate**
   - Create `crates/ui` and move `src/ui/` there.
   - Add `crates/ui/Cargo.toml` with `axum`, `axum-extra`, `sqlx`, `serde`, `uuid`, etc.
   - Update root `Cargo.toml` to be a workspace (keep the existing package as a member).
3. **Introduce a shared core (optional but recommended)**
   - Move `AppState`, `AppError`, `Role`, `crypto`, `auth`, `rbac` into `crates/core`.
   - Update imports in both server and UI crate.
4. **Unify shared domain logic**
   - Move membership/role helpers to core services used by API + UI.
   - Move secret path parsing + env validation to shared helpers.
   - Move API key token generation + scope validation to core.
5. **Improve readability (prepare for templating)**
   - Extract repeated HTML fragments into reusable helper functions.
   - Move SQL into services with named functions for each query.
   - Introduce small validation helpers (e.g., `ensure_value_present`, `ensure_role_*`).
   - Define a templating boundary: `views` produce data structures, templates render.
6. **Introduce templating engine (recommended: Askama)**
   - **Why Askama:** compile-time checked templates, fast rendering, great for type-safe HTML in Rust.
   - Add `askama` (and `askama_axum` if needed) to `crates/ui`.
   - Create a base layout template (nav, banners, topbar) and a page template for each handler.
   - Start by porting the login page + base layout to validate component reuse.
   - Keep `render_page` as a compatibility wrapper during migration, then remove it when all pages are ported.
   - If you want runtime-editable templates, reconsider `tera` later (trade-off: less compile-time safety).
5. **Add tests and safety nets**
   - Unit tests for query builders (e.g., secrets filter) and path parsing.
   - Snapshot tests or string contains tests for key render functions.

### Expected file layout (target)
- `crates/ui/src/lib.rs`
- `crates/ui/src/router.rs`
- `crates/ui/src/handlers/*.rs`
- `crates/ui/src/services/*.rs`
- `crates/ui/src/views/*.rs`
- `crates/ui/src/forms.rs`
- `crates/ui/src/session.rs`
- `crates/ui/src/util.rs`

### Risks and mitigations
- **State coupling:** UI uses `AppState` directly; if moved to core crate, keep API stable and avoid cyclic deps.
- **SQL & crypto errors:** Move carefully; keep query text and encryption logic unchanged while reorganizing.
- **Templates:** Switching engines can introduce formatting regressions; add light snapshot tests.

### Datastar integration (Rust SDK)
- Refactor should adopt a Datastar Rust SDK for server-driven reactive updates.
- Encapsulate Datastar-specific response helpers in `views/` or a `datastar/` module to keep handlers small.
- Define a clear boundary for Datastar actions (e.g., streaming responses, partials) vs. full-page renders.
- Validate compatibility with the chosen templating engine (Askama) for partial templates/components.

#### Suggested module structure
- `crates/ui/src/datastar/mod.rs`
  - `actions.rs` — server-side action handlers (e.g., inline updates, partial re-renders).
  - `responses.rs` — helpers to build Datastar responses (partials, streams).
  - `templates/` — Askama partials specifically used by Datastar updates.

#### Handler patterns (examples)
- **Full page render (standard):**
  - GET `/ui/login` -> render `LoginPage` template via `render_page`.
- **Datastar action (reactive):**
  - POST `/ui/projects/{project}/members` -> return partial row/table fragment instead of full page.
  - POST `/ui/projects/{project}/api-keys` -> return "new key" row fragment and reset form state.

#### Integration guidance
- Keep Datastar responses isolated so core handlers can remain plain `IntoResponse`.
- Prefer returning **partials** that map to small Askama templates (row, card, banner).
- If the SDK supports streaming, use it only for high-impact flows (e.g., secret reveal, key generation).

### Shared functions to move into `crates/core`
From `src/ui.rs`:
- `require_project_role`
- `ensure_owner_or_maintainer`
- `ensure_write_role`
- `parse_secret_rest` + `split_path_key`
- `default_envs` + `is_env_allowed`
- `generate_api_token`
- `validate_scopes`

From `src/secrets.rs`:
- `require_project_role` (replace with shared core version)
- `ensure_write_role` (replace with shared core version)
- `parse_secret_rest` + `split_path_key` (replace with shared core version)
- `validate_create`, `validate_update`
- `encrypted_from_row`, `bytes_to_nonce`
- `insert_version` (if shared with UI create/update paths)

From `src/api_keys.rs`:
- `require_project_role` (replace with shared core version)
- `ensure_owner_or_maintainer` (replace with shared core version)
- `validate_create_request`
- `generate_api_token`

### Decisions captured
1. Option A (`core` crate) preferred.
2. UI crate is library-only.
3. Target a templating engine (post-extraction phase).
