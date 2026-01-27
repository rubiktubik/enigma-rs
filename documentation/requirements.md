Unten ist ein umsetzungsnaher Anforderungs- und Architekturplan (MVP + sinnvolle Erweiterungspunkte) für einen minimalistischen Secret Server in Rust, mit Postgres-Backend, durchgängiger Verschlüsselung, einer Datastar-Weboberfläche und einer sauberen Anbindung an den **External Secrets Operator (ESO)** in Kubernetes.

Ich formuliere das so, dass es direkt als Implementierungs-Backlog (Epics/Stories) und als technische Spezifikation dienen kann.

---

## 1) Ziele, Nicht-Ziele, Leitprinzipien

### Ziele (MVP)

1. **Secrets sicher speichern** in Postgres, **immer verschlüsselt** (at rest).
2. **CRUD** für Secrets (Create/Read/Update/Delete) inkl. Metadaten.
3. **Web UI** (Datastar) für einfache Verwaltung (listen, erstellen, editieren, löschen).
4. **API** so gestalten, dass ESO Secrets über HTTP abrufen kann (praktisch: ESO *Webhook Provider*). ([external-secrets.io][1])
5. Minimalistische, robuste Ops: Migrationen, Docker, Konfiguration per ENV, Health/Readiness.

### Nicht-Ziele (für den ersten Wurf)

* Kein komplexes Team-/Org-Management, keine SCIM/SSO, keine Policies/Approval-Flows.
* Keine Client-SDKs; zunächst HTTP API + Web UI.
* Kein komplexes Secret-Injection/Agent auf Nodes.

### Leitprinzipien

* **Security-first** (Threat Model → Crypto → AuthN/AuthZ).
* **Minimal surface area** (kleiner Feature-Satz, klare Grenzen).
* **Versionierbarkeit** (zumindest optional), um Updates sauber nachzuverfolgen.
* **Provider-fähig** für ESO via standardisiertem HTTP-Abruf (Webhook). ([external-secrets.io][1])

---

## 2) Systemübersicht (High-Level Architektur)

**Komponenten**

* **Rust Backend** (HTTP)

  * REST API (JSON)
  * Server-side rendered HTML + Datastar-Interaktionen
  * Auth (Session für UI, Token für API)
* **Postgres**

  * Tabellen für Secrets, Versionen, Metadaten, Benutzer/API-Keys, Audit-Log
* **Krypto-Layer**

  * Envelope Encryption (DEK pro Secret, KEK als Master Key)
  * AEAD (z. B. AES-256-GCM oder ChaCha20-Poly1305)
* **Deployment**

  * Container Image
  * Konfiguration via ENV
  * TLS via Reverse Proxy (Ingress) oder direkt im Service

**Warum Envelope Encryption?**

* Ermöglicht Key Rotation und minimale Blast-Radius-Reduktion: pro Secret eigener DEK, Master Key (KEK) schützt nur die DEKs.

Infisical nutzt für Verschlüsselungs-/Key-Themen typischerweise ein KMS-Konzept; du kannst minimal mit ENV-KEK starten und später erweitern. ([infisical.com][2])

---

## 3) Threat Model und Sicherheitsanforderungen

### Angreifer-/Risikoszenarien

1. **DB Leak** (Dump von Postgres): darf **keine Klartext-Secrets** preisgeben.
2. **App Server Compromise**: reduziert durch kurze Token-Lebensdauer, Audit, optional IP-Allowlist.
3. **Insider/Fehlkonfiguration**: RBAC, Audit Log, saubere Scopes.
4. **Replay / Secret Swapping**: AEAD mit **AAD** (Associated Data) binden Ciphertext an Kontext (Secret-ID, Pfad, Version, Env).

### Security-Anforderungen (MVP)

* **AEAD** mit Nonce/IV pro Encrypt.
* **Master Key** (KEK) niemals in DB; nur via ENV/Secret im Deployment.
* **Passwort-Hashing**: Argon2id (oder scrypt).
* **Transport**: HTTPS erforderlich (Ingress/Proxy).
* **Audit-Log**: mindestens: wer, was, wann, welches Secret (ohne Klartext).

---

## 4) Datenmodell (Postgres) – Vorschlag

### Kernkonzepte

* **Workspace/Project** (optional im MVP; mindestens ein Namespace)
* **Environment** (z. B. `dev`, `prod`)
* **Secret** (Key + Value + Metadaten)
* **SecretVersion** (optional, aber sehr empfehlenswert)
* **Identity** (User, API Key)
* **ACL/RBAC** (min. Rollen: read / write / admin)
* **AuditEvent**

### Tabellen (konkret)

**`users`**

* `id (uuid)`, `email`, `password_hash`, `created_at`, `disabled_at`

**`api_keys`**

* `id (uuid)`, `user_id`, `name`, `token_hash`, `scopes (text[])`, `created_at`, `expires_at`, `last_used_at`

**`secrets`**

* `id (uuid)`
* `namespace (text)` (z. B. project/workspace)
* `environment (text)`
* `path (text)` (z. B. `apps/payment`)
* `key (text)` (z. B. `DATABASE_URL`)
* `latest_version (int)`
* `deleted_at (timestamp null)`
* Uniqueness: `(namespace, environment, path, key, deleted_at is null)`

**`secret_versions`**

* `secret_id (uuid)`
* `version (int)`
* `ciphertext (bytea)`
* `nonce (bytea)`
* `enc_dek (bytea)` (DEK verschlüsselt mit KEK)
* `algo (text)` (z. B. `chacha20poly1305`)
* `kek_key_id (text)` (für Rotation)
* `created_at`, `created_by`
* Primary key: `(secret_id, version)`

**`audit_events`**

* `id`, `actor_type (user|api_key)`, `actor_id`, `action`, `target_secret_id`, `timestamp`, `metadata (jsonb)`

**`rbac_bindings`** (minimal)

* `subject_type`, `subject_id`, `namespace`, `role`

---

## 5) Kryptografie-Design (implementierungsnah)

### Primitive / Algorithmus

* AEAD: **ChaCha20-Poly1305** (einfach, schnell, gute Libraries) oder AES-256-GCM.
* Randomness: OS CSPRNG.
* DEK: 256-bit random.
* Nonce: 96-bit random (je nach AEAD).

### Envelope Flow

**Encrypt(secret_value, context):**

1. Generiere `dek`.
2. `ciphertext = AEAD_Encrypt(dek, nonce, plaintext=secret_value, aad=context)`
3. `enc_dek = AEAD_Encrypt(kek, nonce2, plaintext=dek, aad=secret_id|kek_key_id)`
4. Speichere: `ciphertext`, `nonce`, `enc_dek`, `algo`, `kek_key_id`

**Decrypt:**

1. `dek = AEAD_Decrypt(kek, enc_dek, aad=...)`
2. `plaintext = AEAD_Decrypt(dek, ciphertext, aad=context)`

### AAD-Kontext (wichtig)

* `namespace|environment|path|key|version|secret_id`
  Damit kann ein Angreifer nicht trivially Ciphertexts zwischen Einträgen austauschen (Swap).

### Key Rotation (MVP-Ready)

* Konfiguration: `KEK_CURRENT_ID`, `KEK_CURRENT_VALUE`, optional `KEK_OLD_VALUES[]`
* Decrypt akzeptiert alte KEKs; Update/Create nutzt nur aktuellen.
* Optionaler Admin-Job: Rewrap `enc_dek` auf neuen KEK (ohne Klartext in Logs).

Hinweis: Falls du später „richtiges“ KMS integrieren willst, orientiert sich das an dem Muster, das auch Infisical in KMS-Konfigurationen beschreibt. ([infisical.com][2])

---

## 6) HTTP API (REST) – Endpunkte und Semantik

### Auth

* `POST /api/v1/auth/login` (UI Session) → Cookie
* `POST /api/v1/auth/token` (optional) → JWT/Opaque Token
* API Keys: `Authorization: Bearer <token>`

### Secrets CRUD (für UI + Automationen)

* `GET /api/v1/namespaces/{ns}/envs/{env}/secrets?path=...`

  * Listet Keys + Metadaten (kein Klartext)
* `GET /api/v1/namespaces/{ns}/envs/{env}/secrets/{path}/{key}`

  * Liefert Secret (klar) **nur** bei passendem Scope
* `POST /api/v1/.../secrets`

  * Body: `{ path, key, value, metadata }`
* `PUT /api/v1/.../secrets/{path}/{key}`

  * Update (neue Version)
* `DELETE /api/v1/.../secrets/{path}/{key}`

  * Soft delete

### Observability/Ops

* `GET /healthz` (liveness)
* `GET /readyz` (db connectivity + migrations ok)
* `GET /metrics` (Prometheus optional)

### API Response-Formate

* Für Admin/UI: ausführliche JSON-Objekte
* Für ESO-Webhook: minimaler JSON-Body (siehe Abschnitt 8)

---

## 7) Web UI mit Datastar – Funktionsumfang und Anforderungen

Datastar ist „Bring Your Own Backend“ und zielt auf reaktive Web Apps, häufig via Stream/SSE-Pattern. ([Datastar][3])

### UI-Seiten (MVP)

1. **Login**
2. **Secret Explorer**

   * Namespace/Env Auswahl
   * Pfad-Browser (Filter)
   * Tabelle: Key, Updated, Aktionen
3. **Create/Edit Secret**

   * Key, Value (textarea)
   * Option: “show/hide”
4. **Delete**

   * Modal + Soft delete

### UI-Technik (Anforderung)

* Server rendert HTML (Templates) und liefert Datastar-kompatible Events/Responses.
* Keine Secret-Werte in Listenansichten.
* CSRF-Schutz für Session-basierte Aktionen.
* UX-Details: Copy-to-clipboard für Value nur in Detailansicht.

---

## 8) External Secrets Operator (Kubernetes) – Provider-Strategie

### Empfehlung (minimal & robust): ESO **Webhook Provider**

ESO kann Secrets von beliebigen HTTP-Endpunkten holen, wenn ein JSON zurückkommt; Webhook Provider unterstützt Templating und nutzt `remoteRef` zur Übergabe des gewünschten Keys. ([external-secrets.io][1])

#### Ziel: Ein stabiler „Fetch“-Endpoint

* `GET /api/v1/eso/fetch?ref=<project>/<env>/<path>/<key>`
* Auth über Bearer Token (separates API Key Scope, z. B. `eso:read`)
* Response:

```json
{ "value": "<klartext-secret>", "version": 12 }
```

#### ESO SecretStore Beispiel (Webhook)

(als Anforderung: Doku/Examples im Repo mitliefern)

* Webhook Provider Templating erlaubt, `remoteRef` zu nutzen. ([external-secrets.io][1])
* Ergebnis wird via `jsonPath` extrahiert. ([external-secrets.io][1])

Beispiel-Idee (konzeptionell):

* `remoteRef.key` enthält z. B. `acme/prod/apps/payment/DATABASE_URL`
* Server parsed das in `<project>/<env>/<path>/<key>`

**Server-Anforderung:** Der Endpoint muss deterministisch, schnell und stabil sein (keine UI-Redirects, klare 401/403/404).

### Alternative (später)

* Eigener ESO Provider in Go (separates Projekt) – nicht nötig, solange Webhook ausreicht.

---

## 9) AuthZ/RBAC – Minimal, aber brauchbar

### Scopes (API Keys)

* `secrets:read`
* `secrets:write`
* `secrets:admin`
* `eso:read` (nur GET-Fetch Endpoints, kein Listen)

### Rollen (UI)

* `admin`: alles
* `editor`: CRUD Secrets
* `reader`: lesen (inkl. Werte), kein Schreiben

### Namespace-Isolation

* RBAC Bindings immer an `namespace` gebunden (oder `*` für global admin).

---

## 10) Konfiguration & Deployment-Anforderungen

### Konfiguration (ENV)

* `DATABASE_URL`
* `HTTP_BIND_ADDR`
* `PUBLIC_BASE_URL`
* `KEK_CURRENT_ID`, `KEK_CURRENT_VALUE`
* `KEK_OLD_VALUES` (optional)
* `SESSION_SECRET`
* `LOG_LEVEL`

### Container

* Multi-stage build
* Nicht-root User
* Healthcheck

### Migrationen

* `sqlx migrate` (oder refinery/flyway-ähnlich)
* Startup-Check: DB erreichbar, Schema aktuell.

### TLS

* Standard: TLS termination via Ingress/Reverse Proxy.
* Option: native TLS (später).

---

## 11) Logging, Audit, Datenschutz

### Audit Events (MVP)

* login success/fail
* secret created/updated/deleted
* secret read (insb. über ESO-Fetch)
* api key created/rotated (wenn UI-Funktion)

**Wichtig:** niemals Secret-Werte loggen.

---

## 12) Test- und Qualitätsanforderungen

### Unit Tests

* Crypto roundtrip, AAD binding, key rotation compatibility
* RBAC decisions
* Validation (Pfad/Key constraints)

### Integration Tests (Testcontainers)

* Postgres + Migrationen + CRUD
* ESO-Fetch endpoint: 401/403/404/200 + json format

### Security Checks

* Static analysis (clippy)
* Dependency audit (cargo-audit)

---

## 13) Implementierungs-Roadmap (in Epics)

1. **Foundations**

   * axum/actix Setup, config, logging, error model, migrations, DB pool
2. **Crypto Layer**

   * Envelope Encryption module + tests
3. **Auth**

   * User table, login/session, API keys + middleware
4. **Secrets Domain**

   * Schema, CRUD, soft delete, optional versioning
5. **Web UI (Datastar)**

   * Listen/Create/Edit/Delete + server-rendered templates
6. **ESO Integration**

   * Fetch endpoint + Repo-Beispiele (SecretStore/ExternalSecret)
7. **Audit/Observability**

   * audit_events, metrics optional, hardening
8. **Ops Polish**

   * Docker, docs, minimal helm manifests

---
Unten ist eine „Implementierungs-Spezifikation v1“ basierend auf deinen Antworten:

* **Projects/Namespaces**: ja (Multi-Project)
* **Fixe Environments**: ja (konfiguriert, nicht per UI editierbar)
* **Versionierung**: ja (jede Änderung erzeugt eine neue Version)
* **Mehrere User/Rollen**: ja (RBAC pro Project)
* **KEK aus ENV**: ja
* **ESO remoteRef.key**: **ein einzelner String** (kanonisches Format)

Ich formuliere das als Anforderungen + konkrete API/DB/Krypto-Details, sodass du daraus direkt Tickets und Implementierung ableiten kannst.

---

## 1) Domänenmodell und Begriffe

### Entitäten

* **User**: Menschlicher Nutzer mit Login (UI) und optional API-Key-Erstellung.
* **Project** (Namespace): Mandantische Einheit; RBAC wird pro Project vergeben.
* **Environment**: fest definierter Satz, z. B. `dev|staging|prod` (nicht per UI änderbar).
* **Secret**: Identifiziert durch `(project, env, path, key)`.
* **SecretVersion**: Immutable Version des Secret-Werts (verschlüsselt).
* **API Key**: Token für maschinellen Zugriff (inkl. ESO).
* **AuditEvent**: Unveränderliches Log über sicherheitsrelevante Aktionen.

### Identifikatoren / Constraints

* `project_slug`: `[a-z][a-z0-9-]{2,62}` (DNS-label kompatibel)
* `env`: aus konfiguriertem Set (z. B. `dev`, `staging`, `prod`)
* `path`: Unix-artig, z. B. `apps/payment` (ohne führenden Slash), Segmente: `[A-Za-z0-9._-]+`
* `key`: `[A-Za-z0-9._-]{1,128}` (keine Slashes)
* `value`: UTF-8 String, **max. 64 KiB** (vor Verschlüsselung)

---

## 2) Kryptografie-Anforderungen (at rest, serverseitig)

### Ziel

DB-Dump darf keinen Klartext liefern. Secrets werden **vor Speicherung** verschlüsselt und **nur bei autorisiertem Read** entschlüsselt.

### Verfahren: Envelope Encryption

* Pro Secret-Version wird ein **DEK** (Data Encryption Key) random erzeugt (32 Byte).
* Der Secret-Value wird mit DEK via **AEAD** verschlüsselt (z. B. ChaCha20-Poly1305).
* Der DEK wird mit dem **KEK** (Master Key) erneut via AEAD verschlüsselt (“wrapped key”).
* KEK kommt aus **ENV** (kein DB-Storage).

Diese Architektur entspricht dem gängigen Muster „Projekt-/Workspace Keys werden durch Root/Master Key geschützt und damit die Secret-Daten“, wie es auch bei Infisical im Hardening beschrieben ist. ([infisical.com][1])

### AAD (Associated Authenticated Data)

Um Ciphertext-Swapping zu verhindern, MUSS AAD enthalten:

* `project_slug | env | path | key | version | secret_id`
  Jede SecretVersion ist damit kryptografisch an ihren Kontext gebunden.

### Key-Rotation (MVP-ready)

* ENV:

  * `KEK_CURRENT_ID`
  * `KEK_CURRENT_B64`
  * optional `KEK_OLD_<ID>_B64` (oder JSON-Liste)
* Encrypt nutzt immer `KEK_CURRENT_*`
* Decrypt akzeptiert alle konfigurierten KEKs anhand `kek_id` in der DB.
* Optionales Admin-Tool: “rewrap” von `enc_dek` (ohne Secret-Value zu loggen).

---

## 3) RBAC (Rollen/Scopes) – Anforderungen

### Rollen pro Project

* **owner**: volle Rechte inkl. Member-/Key-Management, KEK-Rotation-Tools (sofern angeboten)
* **maintainer**: Secrets CRUD, Read Klartext, keine Owner-Aufgaben
* **reader**: Secrets lesen (inkl. Klartext), kein Schreiben
* **eso_reader**: nur „Fetch“-API (kein Listen, kein UI), minimaler Scope

### RBAC-Matrix (Kurz)

| Aktion                          | owner | maintainer | reader |    eso_reader |
| ------------------------------- | ----: | ---------: | -----: | ------------: |
| Secrets listen (Metadaten)      |     ✓ |          ✓ |      ✓ |             ✗ |
| Secret lesen (Klartext)         |     ✓ |          ✓ |      ✓ | ✓ (nur Fetch) |
| Secret erstellen/ändern/löschen |     ✓ |          ✓ |      ✗ |             ✗ |
| Projekt-Member verwalten        |     ✓ |          ✗ |      ✗ |             ✗ |
| API-Keys verwalten              |     ✓ | optional ✓ |      ✗ |             ✗ |
| Audit einsehen                  |     ✓ |          ✓ |      ✓ |    ✗/optional |

---

## 4) Datenbankmodell (Postgres) – DDL-Entwurf

> Hinweis: UUID v4 oder v7; `citext` für case-insensitive emails; Soft-delete für Secrets.

### Tabellen

**projects**

* `id uuid pk`
* `slug text unique not null`
* `name text not null`
* `created_at timestamptz not null`

**users**

* `id uuid pk`
* `email citext unique not null`
* `password_hash text not null`
* `created_at timestamptz not null`
* `disabled_at timestamptz null`

**project_members**

* `project_id uuid fk projects`
* `user_id uuid fk users`
* `role text not null` (enum via check)
* `created_at timestamptz not null`
* PK `(project_id, user_id)`

**api_keys**

* `id uuid pk`
* `project_id uuid fk projects null` (optional global; empfohlen: project-bound)
* `created_by uuid fk users`
* `name text not null`
* `token_hash bytea not null` (nur Hash speichern)
* `scopes text[] not null`
* `expires_at timestamptz null`
* `last_used_at timestamptz null`
* `created_at timestamptz not null`

**secrets**

* `id uuid pk`
* `project_id uuid fk projects`
* `env text not null`
* `path text not null`
* `key text not null`
* `latest_version int not null default 0`
* `deleted_at timestamptz null`
* `created_at timestamptz not null`
* `updated_at timestamptz not null`
* Unique: `(project_id, env, path, key)` **where deleted_at is null**

**secret_versions**

* `secret_id uuid fk secrets`
* `version int not null`
* `ciphertext bytea not null`
* `nonce bytea not null`
* `enc_dek bytea not null`
* `dek_nonce bytea not null`
* `algo text not null`
* `kek_id text not null`
* `created_by uuid null` (user oder null bei api-key)
* `created_at timestamptz not null`
* PK `(secret_id, version)`

**audit_events**

* `id uuid pk`
* `project_id uuid fk projects`
* `actor_type text not null` (user|api_key)
* `actor_id uuid not null`
* `action text not null`
* `target_type text not null` (secret|project|apikey|member)
* `target_id uuid null`
* `occurred_at timestamptz not null`
* `metadata jsonb not null default '{}'::jsonb`

### Indizes (Minimum)

* secrets: `(project_id, env, path)` für List
* secret_versions: `(secret_id, version desc)` optional
* audit_events: `(project_id, occurred_at desc)`

---

## 5) API-Design (REST) inkl. Fehlercodes

### Gemeinsame Anforderungen

* JSON Fehlerformat:

```json
{ "error": { "code": "FORBIDDEN", "message": "...", "request_id": "..." } }
```

* Statuscodes:

  * `400` invalid input
  * `401` unauthenticated
  * `403` unauthorized
  * `404` not found (wichtig für ESO, siehe unten)
  * `409` conflict (duplicate key)
  * `422` validation
  * `429` rate limited
  * `500` internal

### Auth

**UI Session**

* `POST /api/v1/auth/login` {email, password} → Set-Cookie (HttpOnly, SameSite=Lax/Strict)
* `POST /api/v1/auth/logout`

**API Key**

* `POST /api/v1/projects/{project}/api-keys` (owner/maintainer) → gibt **nur einmal** das Token zurück
* `GET /api/v1/projects/{project}/api-keys`
* `DELETE /api/v1/projects/{project}/api-keys/{id}`

Token-Speicherung: nur Hash in DB (z. B. Argon2id über Token).

### Projects & Members

* `POST /api/v1/projects` (owner global / initial admin) → create project
* `GET /api/v1/projects`
* `GET /api/v1/projects/{project}`
* `POST /api/v1/projects/{project}/members` {email, role}
* `PATCH /api/v1/projects/{project}/members/{user}` {role}
* `DELETE /api/v1/projects/{project}/members/{user}`

### Secrets CRUD (versioniert)

* `GET /api/v1/projects/{project}/envs/{env}/secrets?path=apps/payment`

  * Rückgabe: Liste ohne values (Metadaten + latest_version + updated_at)
* `GET /api/v1/projects/{project}/envs/{env}/secrets/{path}/{key}`

  * Rückgabe: Klartext + version + created_at (nur roles mit read)
* `GET /api/v1/projects/{project}/envs/{env}/secrets/{path}/{key}/versions`
* `GET /api/v1/projects/{project}/envs/{env}/secrets/{path}/{key}/versions/{version}`
* `POST /api/v1/projects/{project}/envs/{env}/secrets`

  * Body: `{ "path": "apps/payment", "key": "DATABASE_URL", "value": "...", "metadata": {...} }`
  * erzeugt Secret + Version 1
* `PUT /api/v1/projects/{project}/envs/{env}/secrets/{path}/{key}`

  * Body: `{ "value": "...", "metadata": {... optional ...} }`
  * erzeugt neue Version (latest_version += 1)
* `DELETE /api/v1/projects/{project}/envs/{env}/secrets/{path}/{key}`

  * Soft delete; **fetch** soll danach `404` liefern (für ESO-Lifecycle)

---

## 6) External Secrets Operator (ESO) Integration (Webhook Provider)

Du willst `remoteRef.key` als **einzelnen String**. Dafür definieren wir ein kanonisches Format:

### remoteRef.key Format (kanonisch)

```
<project_slug>/<env>/<path>/<key>
```

Parsing-Regel:

* Segment 1 = project_slug
* Segment 2 = env
* Letztes Segment = key
* Dazwischen = path (kann mehrere Segmente haben)

Beispiel:
`acme/prod/apps/payment/DATABASE_URL`

### Fetch Endpoint (für ESO)

* `GET /api/v1/eso/fetch?ref={{ .remoteRef.key }}`
* Header: `Authorization: Bearer {{ .auth.token }}`

Antwort:

```json
{ "value": "<klartext>", "version": 12 }
```

**Wichtig:** Der ESO Webhook Provider kann URL, Header, Body und jsonPath templaten und hat Zugriff auf `remoteRef`. Er unterstützt auch `method`/`body` Felder. ([external-secrets.io][2])
**404 Semantik:** Wenn der Endpoint `404` zurückgibt, interpretiert ESO das Secret als gelöscht und kann abhängig von `deletionPolicy` reagieren. ([external-secrets.io][2])

### Empfehlung zur Robustheit

* **Option A (GET Query, minimal):** wie oben.
* **Option B (POST Body, robust gegen Encoding):**

  * `POST /api/v1/eso/fetch`
  * Body: `{"ref":"{{ .remoteRef.key }}" }`
  * In SecretStore: `method: POST`, `body: '{"ref":"{{ .remoteRef.key }}"}'` (Webhook unterstützt body templating). ([external-secrets.io][2])

Ich würde B bevorzugen, wenn du sehr frei in erlaubten Zeichen sein willst; A ist ok, wenn du `remoteRef.key` strikt auf die oben definierten Zeichen beschränkst.

### SecretStore / ExternalSecret Beispiel (konzeptionell)

* `spec.provider.webhook.url: http://secret-server/api/v1/eso/fetch?ref={{ .remoteRef.key }}`
* `result.jsonPath: $.value`

Die Webhook-Provider Dokumentation zeigt genau dieses Muster mit `remoteRef.key` in der URL und `jsonPath` auf das Ergebnis. ([external-secrets.io][2])

---

## 7) Datastar Web UI – Anforderungen

Datastar arbeitet „Bring Your Own Backend“ und akzeptiert sowohl `text/html` als auch `text/event-stream` (SSE), d. h. du kannst klassisches SSR liefern und bei Bedarf reaktiv per SSE/HTML-Fragmente patchen. ([Datastar][3])

### UI-Scope (MVP)

1. **Login**
2. **Project Switcher**
3. **Secret Browser**

   * Filter: env (Dropdown), path (Input), key (Input)
   * Tabelle ohne values
4. **Secret Detail**

   * Wert anzeigen (mit “show/hide”), Copy-to-clipboard
   * Versionsliste + Anzeige einer Version
5. **Create / Update / Delete**

   * Create/Update erzeugt neue Version
6. **User/Member Management**

   * Mitgliederliste, Rollen ändern, einladen (per Email + initial password flow oder Admin-set)
7. **API Key Management**

   * Erstellen, einmaliges Anzeigen, löschen

### UI-Interaktion (Datastar-konform)

* Für mutierende Aktionen (`create/update/delete`) liefert Backend:

  * HTML Partial (z. B. aktualisierte Tabelle/Row)
  * plus ggf. Datastar-Header (mode/selector) oder SSE Stream (optional, später)
* Minimale Implementierung kann auch komplett SSR + klassische POST-Redirect-GET sein; Datastar kann dann inkrementell hinzugefügt werden.

---

## 8) Konfiguration (ENV) und Betriebsanforderungen

### Fixe Environments (deine Vorgabe)

* `ENVIRONMENTS=dev,staging,prod` (zur Laufzeit fix; UI nur Auswahl)
* Validierung: env muss in dieser Liste sein, sonst `422`

### Weitere ENV

* `DATABASE_URL`
* `HTTP_BIND=0.0.0.0:8080`
* `PUBLIC_BASE_URL` (für Links/CSRF)
* `KEK_CURRENT_ID`, `KEK_CURRENT_B64`
* `KEK_OLD_KEYS_B64` (optional)
* `SESSION_SECRET`
* `PASSWORD_HASH_COST` (optional)
* `LOG_LEVEL`

### Security Defaults

* TLS via Ingress/Reverse Proxy
* Cookies: HttpOnly, Secure, SameSite
* Rate limiting auf Login und ESO-Fetch (z. B. token-bucket)
* Striktes Logging: nie values, nie plaintext

---

## 9) Audit / Observability – Mindestanforderungen

AuditEvents für:

* login success/failure
* secret read (inkl. ESO fetch), create, update, delete
* member role changes
* api key created/deleted

Endpoints:

* `GET /healthz` (liveness)
* `GET /readyz` (db ok, migrations ok)

---

## 10) Implementierungs-Backlog (Epics → Stories)

1. **Core Skeleton**

   * Rust HTTP (axum/actix), config, error model, request_id, logging
   * DB pool + migrations
2. **Crypto Module**

   * AEAD encrypt/decrypt, AAD binding, tests
   * KEK rotation support
3. **Auth & RBAC**

   * users, sessions, password hashing
   * project_members, role middleware
   * api keys + scopes middleware
4. **Projects**

   * CRUD + member management
5. **Secrets (Versioniert)**

   * schema, create/update/version reads, soft delete
   * list endpoints ohne values
6. **ESO Fetch**

   * `GET/POST /api/v1/eso/fetch` + 401/403/404 semantics
   * Repo: Beispiel YAML (SecretStore, ExternalSecret)
7. **Datastar UI**

   * pages + forms + partial updates
8. **Audit + Ops Polish**

   * audit_events, metrics optional, docker, helm manifests

---

Zusätzlich:
1. **Fixe Environments – Namen:** Ich setze standardmäßig `dev,staging,prod`.
2. **Initial Admin Bootstrapping:** Empfehlung: `ADMIN_EMAIL` + `ADMIN_PASSWORD` nur beim ersten Start; danach deaktivieren.
3. **API Key Bindung:** Empfehlung: API Keys **project-bound** (sauberer Multi-Tenant-Schutz).
