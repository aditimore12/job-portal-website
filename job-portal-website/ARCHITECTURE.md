# Architecture — TalentBridge

## Request flow

Browser (`public/`) → same-origin JSON API (`server.js`) → role/policy checks → SQLite (`data/app.sqlite`).

## Persistence model

`users` stores salted scrypt password hashes and role scopes. `sessions` stores hashes of random session tokens and their expiry. Each resource has its own SQLite table with explicit fields derived from `project.json`, plus creation/update metadata. `audit_logs` records sign-in and data mutation events.

## Trust boundaries

- Authentication is validated on the server; the browser does not get password hashes or session tokens in JavaScript.
- The server assigns ownership identity fields for supported self-service actions.
- Resource reads and writes pass through role and record-scope checks.
- Inputs are checked against declared field types, required rules and enum options.
- Static content is served from `public/`; path traversal is rejected.
- Same-origin requests, restrictive cookies and basic security response headers are applied.

## Limitations

This build is intended for local demonstration and evaluation. Before production use, add formal schema migrations, stronger CSRF controls if cookie policy changes, durable audit retention, backup/restore, operational monitoring, production secrets management, automated security testing and a reviewed deployment pipeline.
