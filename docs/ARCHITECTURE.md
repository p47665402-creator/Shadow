# Architecture & security design

## Layers

```
React UI (Vite, Recharts, dark theme)
      │  fetch /api/* with Bearer token
      ▼
FastAPI routers ──► deps.get_current_user (JWT) ──► deps.ensure_authorized_target (whitelist)
      │                                                     │
      ▼                                                     ▼
services (scanners, CVE KB, password lab, assistant, reports)
      │
      ▼
SQLAlchemy models: User · Project · Target · Scan · Finding · AuditLog · Report
```

## Request lifecycle of a scan

1. `POST /api/scans/<module>` with `{project_id, target, options}` and a Bearer JWT.
2. `get_current_user` validates the JWT and applies the per-IP API rate limit.
3. `ensure_authorized_target`:
   - the project must exist and belong to the user;
   - the project must have `authorized=true` (explicit authorization with a reference);
   - the normalized target must match a whitelisted value (`value` or `*.wildcard`).
   Any failure stops the request with 403/404 **before** any network activity.
4. A `Scan` row is created (`status=running`), an audit entry is written.
5. The module service runs (bounded threads/timeouts, connect-scan/GET only).
6. Results are stored as JSON; derived findings become `Finding` rows with severity,
   CVSS and recommendations; a completion audit entry is written.
7. Failures mark the scan `failed` with the error text — a failed scan is never reported as successful.

## Threat model & guardrails

| Risk | Mitigation |
|---|---|
| Scanning assets without permission | Hard whitelist + explicit project authorization + audit log; toggle `REQUIRE_EXPLICIT_AUTHORIZATION` cannot disable the gate (inverted check). |
| Credential theft / brute force | Out of scope by design: no login probing, no cracking, no credential storage anywhere in the codebase. |
| Destructive probing | Only TCP connect, HTTP GET and TLS handshakes; bounded concurrency (`MAX_SCAN_THREADS`) and timeouts (`SCAN_TIMEOUT_SECONDS`). |
| Credential stuffing of the platform | PBKDF2 (240k iterations) + JWT expiry + API rate limiting. |
| Supply chain | Security core (hashing, JWT, rate limiter) is stdlib-only; frontend/backend dependencies kept minimal. |
| Sensitive data in reports | Evidence fields are truncated (500 chars in PDF, 4000 in DB) and limited to headers/status snippets. |

## Data model highlights

- `Project.authorized` + `Project.authorization_ref`: explicit, traceable authorization.
- `Target.value` supports wildcards (`*.example.com`) resolved by `deps._target_matches`.
- `Scan.result` keeps the full technical JSON; `Finding` is the reportable abstraction.
- `AuditLog` is append-only in spirit (no update/delete endpoints exist).

## Extending

- New scanner: add a service in `app/services/`, a router in `app/routers/scans.py` reusing
  `_execute` (it enforces authorization, persistence, findings and audit), then a frontend page
  wrapping `components/ScanRunner.jsx` with the new module name.
- New CVE knowledge: append to `CVE_KB` in `app/services/cve_map.py`.
- LLM assistant: any OpenAI-compatible chat endpoint works via `MISTRAL_API_URL`.
