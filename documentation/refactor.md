# Refactor ideas for enigma-rs

This document summarizes opportunities to make the codebase more structured, more maintainable, and more idiomatic Rust. It is intentionally scoped to incremental steps that can be tackled independently.

## 1) Tighten module boundaries (HTTP vs. domain vs. persistence)

**Current state**
- The top-level crate mixes HTTP handlers, database access, and business rules in `src/` (e.g., `api_keys.rs`, `secrets.rs`, `eso.rs`).
- `crates/core` contains shared domain logic but still includes HTTP-related concerns (e.g., Axum extractors in `auth.rs`).

**Suggested refactor**
- Create a thin **HTTP layer** (handlers, extractors, request/response types) in the top-level crate.
- Move **domain services** (auth, secrets, api key validation, business rules) into `crates/core` (or a new `crates/domain`). These modules should be framework-agnostic.
- Introduce a **persistence layer** (e.g., `repositories` module) that owns SQL and mapping (using `sqlx::query_as` and `#[derive(sqlx::FromRow)]` structs).

**Benefits**
- Clearer ownership: HTTP, domain, and DB logic are separated.
- Easier unit testing for business rules without HTTP/DB setup.
- Smaller modules with single responsibilities.

## 2) Use typed database models and query helpers

**Current state**
- Many queries use `sqlx::query` with ad-hoc `Row::get` reads.
- Mapping logic is repeated and spread across handlers.

**Suggested refactor**
- Define DB row structs with `#[derive(sqlx::FromRow)]` (e.g., `ApiKeyRow`, `SecretRow`, `UserRow`).
- Use `sqlx::query_as!`/`query_as` to return typed rows.
- Consolidate SQL into repository functions (e.g., `ApiKeyRepository::list_by_project`).

**Benefits**
- Compile-time column validation (with `query_as!`).
- Safer mapping logic and fewer runtime errors.
- Less boilerplate in handlers.

## 3) Make error handling more composable

**Current state**
- `AppError` is a custom type with helpers; mapping of lower-level errors happens per-call site.
- Several functions convert errors to strings (losing context).

**Suggested refactor**
- Add `impl From<sqlx::Error> for AppError` (or a `DbError` enum) and convert once.
- Use `thiserror`-backed domain errors and map them to `AppError` in the HTTP layer.
- Preserve context (e.g., with `tracing::error!` and `anyhow`/`eyre` in non-HTTP layers).

**Benefits**
- Centralized, consistent error translation.
- More helpful logs and less repetitive error code.

## 4) Introduce service structs for stateful operations

**Current state**
- Several free functions accept `AppState` and operate directly on the pool.

**Suggested refactor**
- Introduce service types that wrap dependencies (e.g., `AuthService { pool }`, `SecretService { pool, keks }`).
- Keep handlers thin: parse request, call service, return response.

**Benefits**
- Easier dependency injection in tests.
- Clearer API boundaries and smaller functions.

## 5) Improve configuration ergonomics

**Current state**
- `Config` uses manual `env::var` lookups and parsing.

**Suggested refactor**
- Use a config crate such as `config` or `figment` and derive structures with defaults.
- Prefer strongly typed enums for environment lists and log levels.
- Centralize environment parsing in one module with a single source of truth.

**Benefits**
- Less custom parsing, better validation.
- Improved dev experience and clearer error messages.

## 6) Tighten types for domain concepts

**Current state**
- Several stringly-typed fields are passed around (project slug, environment, secret path/key).

**Suggested refactor**
- Introduce newtypes (`ProjectSlug`, `EnvName`, `SecretPath`, `SecretKey`) with validation on construction.
- Move parsing/validation from handlers into constructors.

**Benefits**
- Compile-time guarantees and fewer runtime checks.
- Cleaner APIs that enforce invariants.

## 7) Consolidate request/response DTOs

**Current state**
- Request and response types are spread across modules, sometimes mixed with business logic.

**Suggested refactor**
- Create dedicated `dto` modules for each HTTP surface (auth, secrets, api_keys, admin).
- Keep DTOs purely for serialization; domain types live elsewhere.

**Benefits**
- Easier to reason about API contracts.
- Cleaner separation between external and internal data models.

## 8) Consider a dedicated "core" interface

**Current state**
- Top-level crate uses `enigma_core` directly with many internal modules.

**Suggested refactor**
- Expose a small set of public service functions/types in `enigma_core`.
- Keep internal modules private by default and re-export stable APIs.

**Benefits**
- Easier upgrades/refactors without breaking the HTTP layer.
- More stable boundaries for future CLI or worker integrations.

## 9) Strengthen tests around domain logic

**Current state**
- Some tests exist in handlers and config, but domain logic is not isolated.

**Suggested refactor**
- Add unit tests in `crates/core` for validation logic (e.g., secret parsing, scope validation).
- Add integration tests for repository queries using `sqlx::test` (or a test DB).

**Benefits**
- Better coverage for core logic without relying on HTTP routing tests.
- Faster, more focused tests.

## 10) Small idiomatic tweaks

- Prefer `&str` parameters for read-only string inputs where possible.
- Use `Option<T>` or `Result<T, E>` returns instead of sentinel values (e.g., `"unknown"` for request IDs).
- Extract repetitive error messages/strings into constants.
- Consider deriving `Debug`/`Clone` for DTOs that cross boundaries.

---

### Suggested refactor plan (incremental)

1. Add repository modules and migrate one area (e.g., API keys) to typed rows + query helpers.
2. Extract service structs for secrets + auth and move core logic into `crates/core`.
3. Introduce newtypes for project/env/secret identifiers.
4. Centralize error translation and config parsing.

This plan keeps the project shippable while improving maintainability step-by-step.
