Stand
- Core Skeleton umgesetzt: axum HTTP-Server mit /healthz und /readyz, Config aus ENV, Logging/Tracing inkl. Request-ID, DB-Pool + sqlx-Migrationslauf beim Start.
- Config akzeptiert HTTP_BIND oder HTTP_BIND_ADDR (Fallback 0.0.0.0:8080).
- Placeholder-Migration angelegt, damit das Migration-Setup testbar ist.
- Crypto Module umgesetzt: AEAD Envelope Encryption mit AAD-Binding, KEK-Store inkl. Rotation (aktuell + alte KEKs) und Unit-Tests fuer Roundtrip/AAD/Rotation.
- DB-Schema als Migration hinzugefuegt: projects, users, project_members, api_keys, secrets, secret_versions, audit_events + Indizes und Checks.
- Auth begonnen: Sessions-Tabelle, Login/Logout-Endpunkte, Passwort-Hashing (Argon2id) und API-Key-Verifikation (Bearer <uuid>.<secret>).
- RBAC-Grundlagen: Rollen-Enum, Scope-Guards und Middleware-Helfer fuer API-Key-Scopes.
- API-Key Endpunkte umgesetzt: Create/List/Delete je Projekt inkl. Token-Generierung und Hashing, Scope-Validierung, Tests.
- ESO Fetch Endpoint angelegt und mit Scope-Check (eso:read) abgesichert; Pfad-Parsing validiert Key-Segment.
- Secrets CRUD + Versionierung umgesetzt: List/Create/Update/Delete, Versions-Endpoints, AEAD-Verschluesselung mit AAD-Binding.

Naechste Schritte
- Error-Model und Request-ID in weiteren Endpoints konsistent verwenden.
- ESO Fetch-Logik gegen Secrets umsetzen (403/404/200 Semantik).

Offene Fragen
- Keine offenen Fragen.
