# E2E Test Plan (crates/ui)

This document lists all end-to-end tests for the `crates/ui` web experience.
It includes the existing Playwright tests plus a plan for additional coverage.

Reference implementation: `e2e/tests/login.spec.ts`

## Scope
- UI routes, access control, and critical user flows implemented in `crates/ui`.
- Form submissions, redirects, and success/error notices.
- Navigation and per-project context switching.

## Assumptions
- Test users exist (admin + regular user).
- Database is seeded with at least one project and default environments.
- Playwright fixtures provide `baseUrl` and credentials.

## Existing tests (current)
- [x] Login redirects to projects
  - Route: `GET /ui/login` + `POST /ui/login`
  - Asserts redirect to `/ui/projects` and page heading.

- [x] Admin can create a project
  - Route: `POST /ui/admin/projects`, then `GET /ui/projects`
  - Asserts notice and the new project card is visible.

## Planned tests (to add)

### Auth & session
- [x] Login failure shows error notice
  - Submit invalid credentials.
  - Assert redirect to `/ui/login?error=Invalid%20credentials`.

- [x] Logout ends session
  - POST `/ui/logout`, then visit `/ui/projects`.
  - Assert redirect to `/ui/login?notice=Signed%20out`.

- [x] Index redirects correctly
  - Unauthenticated: `GET /` -> `/ui/login`.
  - Authenticated: `GET /` -> `/ui/projects`.

### Onboarding (forced password change)
- [x] Onboarding required redirect
  - User with `must_change_password = true` logs in.
  - Assert redirect to `/ui/onboarding`.

- [x] Onboarding password validation
  - Empty password -> `Password is required`.
  - Mismatched confirmation -> `Passwords do not match`.

- [x] Onboarding success
  - Valid password update -> redirect `/ui/projects?notice=Password%20updated`.

### Projects list
- [x] Projects page shows cards
  - `GET /ui/projects`
  - Assert project card for seeded project (name + slug).

- [x] Project card routes to default env secrets
  - Click project card link.
  - Assert URL `/ui/projects/{project}/envs/{env}/secrets`.

### Secrets list + filters
- [x] Secrets list page loads
  - `GET /ui/projects/{project}/envs/{env}/secrets`
  - Assert table rows (seeded secret) or empty state.

- [x] Filter by path/key
  - Use query params `?path=...&key=...`.
  - Assert filtered rows only.

- [x] Invalid environment blocked
  - `GET /ui/projects/{project}/envs/invalid/secrets`
  - Assert error UI rendered.

### Create secret
- [x] New secret page renders
  - `GET /ui/projects/{project}/envs/{env}/secrets/new`.

- [x] Create secret success
  - Submit form -> redirect to detail with `notice=Secret%20created`.
  - Assert detail shows path/key/value.

- [x] Create secret validation errors
  - Missing required fields -> assert error notice.

### Secret detail + actions
- [x] View secret detail
  - `GET /ui/projects/{project}/envs/{env}/secrets/{path}/{key}`
  - Assert version, value, and versions list.

- [x] Update secret value
  - Submit update action -> notice `Secret%20updated`.
  - Assert new value shows in detail.

- [x] Delete secret
  - Submit delete action -> redirect to list with `Secret%20deleted`.
  - Assert row removed from list.

### Secret versions
- [x] Versions list
  - `GET /ui/projects/{project}/envs/{env}/secrets/{path}/{key}/versions`
  - Assert version rows.

- [x] Version detail
  - `GET /ui/projects/{project}/envs/{env}/secrets/{path}/{key}/versions/{version}`
  - Assert read-only value + metadata.

### Members
- [x] Members list page
  - `GET /ui/projects/{project}/members`
  - Assert existing members shown.

- [x] Add member
  - Submit email + role.
  - Assert `Member%20added` and row visible.

- [x] Update member role
  - Submit role change.
  - Assert `Member%20updated`.

- [x] Remove member
  - Submit remove.
  - Assert `Member%20removed` and row gone.

### API keys
- [x] API keys list page
  - `GET /ui/projects/{project}/api-keys`
  - Assert existing keys (or empty state).

- [x] Create API key
  - Submit create form.
  - Assert key created page with token.

- [x] Revoke API key
  - Submit delete -> redirect with `Key%20revoked`.
  - Assert key removed from list.

### Admin (admin-only)
- [x] Admin page access control
  - Non-admin visits `/ui/admin` -> forbidden error UI.

- [x] Admin creates user
  - Submit email + temp password.
  - Assert `User%20created`.

- [x] Admin creates project
  - Submit slug + name.
  - Assert `Project%20created` and appears in projects list.

- [x] Admin assigns member
  - Select project + user + role.
  - Assert `Member%20assigned` and membership visible in project members page.

### Navigation + layout
- [x] Active navigation highlights per page
  - Secrets/Members/API Keys/Admin pages show active nav state.

- [x] Project switcher works
  - Use project switcher to navigate between projects.
  - Assert context change in URL and heading.

### Error handling
- [x] Missing/invalid CSRF token
  - Submit a form without token.
  - Assert error response page.

- [x] Unauthorized access
  - Auth required pages redirect to login.

## Prioritization (recommended order)
1) Auth & onboarding
2) Projects + secrets flows
3) Members + API keys
4) Admin flows
5) Navigation + error handling
