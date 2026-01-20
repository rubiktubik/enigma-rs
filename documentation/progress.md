Stand
- Core Skeleton umgesetzt: axum HTTP-Server mit /healthz und /readyz, Config aus ENV, Logging/Tracing inkl. Request-ID, DB-Pool + sqlx-Migrationslauf beim Start.
- Config akzeptiert HTTP_BIND oder HTTP_BIND_ADDR (Fallback 0.0.0.0:8080).
- Placeholder-Migration angelegt, damit das Migration-Setup testbar ist.

Naechste Schritte
- Crypto-Module (Envelope Encryption + Tests) implementieren.
- Erste echte DB-Migrationen fuer Projects/Users/Secrets etc. erstellen.
- Error-Model und Request-ID in weiteren Endpoints konsistent verwenden.

Offene Fragen
- Ist axum als Web-Framework ok oder bevorzugst du actix?
- Sollen wir HTTP_BIND als einzige Variable nutzen oder beide (HTTP_BIND und HTTP_BIND_ADDR) beibehalten?
