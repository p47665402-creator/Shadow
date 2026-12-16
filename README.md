# SHADOW X

**ADVANCED CYBERSECURITY & PENTEST LAB**

SHADOW X is a modular platform for **authorized** security auditing: reconnaissance, network
scanning, web misconfiguration analysis, CVE correlation, OSINT, a defensive password lab,
AI-assisted analysis and professional report generation (PDF/JSON/CSV).

> **Ethics & scope.** SHADOW X only scans targets that are whitelisted on a project explicitly
> marked as authorized (with an authorization reference). It performs no brute force, no
> exploitation, no destructive action, and never collects credentials. Every scan is journaled
> in an audit trail.

## Features

| Module | What it does |
|---|---|
| Reconnaissance | DNS records (A/AAAA/MX/NS/TXT/SOA), reverse DNS, subdomain discovery, WHOIS, TLS metadata |
| Network Scanner | Bounded TCP connect-scan of common ports, banner grabbing, optional `nmap -sV` |
| Web Security | Security headers, cookie flags, tech fingerprinting, exposed-path detection (GET only) |
| Vulnerability Analyzer | Curated CVE knowledge base matched to detected technologies + NVD API enrichment |
| OSINT | DNS/WHOIS/crt.sh correlation into consolidated insights |
| Password Security Lab | Strength scoring, entropy, hash-algorithm comparison, NIST-aligned policy generator |
| Report Generator | Executive summary, scope, methodology, findings, remediation plan — PDF, JSON, CSV |
| AI Assistant | Offline cybersecurity knowledge base, optional Mistral LLM enrichment |
| Dashboard | KPIs, risk distribution, 14-day scan timeline, recent activity (Recharts) |

## Architecture

```
shadow-x/
├── backend/               FastAPI (Python 3.12)
│   └── app/
│       ├── main.py        App factory, CORS, seeding
│       ├── config.py      Environment-driven settings
│       ├── database.py    SQLAlchemy (SQLite default, PostgreSQL ready)
│       ├── models.py      User, Project, Target, Scan, Finding, AuditLog, Report
│       ├── security.py    PBKDF2 hashing, HS256 JWT, rate limiter (stdlib only)
│       ├── deps.py        Auth, whitelist enforcement, audit helpers
│       ├── routers/       auth, projects, targets, scans, vulns, passwords,
│       │                  reports, dashboard, assistant, audit
│       └── services/      dns_recon, tls_scan, http_scan, port_scan, whois_scan,
│                          cve_map, osint_service, password_lab, assistant, report
├── frontend/              React 18 + Vite + Recharts (dark neon UI)
├── docker-compose.yml     backend + nginx-served frontend
└── docs/                  INSTALL.md, ARCHITECTURE.md
```

## Quick start (Docker)

```bash
cp .env.example .env        # set SECRET_KEY and the admin password
docker compose up --build   # frontend on http://localhost:8080
```

## Quick start (manual)

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload          # API on http://localhost:8000, docs at /docs

# Frontend (second terminal)
cd frontend
npm install
npm run dev                            # UI on http://localhost:5173 (proxies /api)
```

## First steps

1. Log in with the seeded admin (`ADMIN_USERNAME` / `ADMIN_PASSWORD`, defaults in `.env.example`) or register a new account (first registered account becomes `admin`).
2. **Projects & Targets** → create a project, click **Authorize** and enter your authorization reference (signed mandate / contract ID).
3. Whitelist the targets you are authorized to test (domain, IP, CIDR, URL; wildcards like `*.example.com` are supported).
4. Run scans from the Reconnaissance / Network / Web / OSINT pages. Any non-whitelisted target is rejected with HTTP 403 and logged.
5. Review findings in **Vulnerabilities**, ask the **AI Assistant**, export from **Reports**.

## CLI usage

All scan engines are also available from the command line (no web UI or database needed) —
handy for Termux, SSH or scripting:

```bash
cd backend
python cli.py network 127.0.0.1 --ports 22,80,8000 --confirm-authorized
python cli.py recon example.com --confirm-authorized --json result.json
python cli.py web example.com --confirm-authorized
python cli.py vuln example.com --confirm-authorized        # CVE KB + NVD live lookup
python cli.py password-eval "123456" "MyS3cretPass!42"
python cli.py hash-compare
python cli.py policy --length 20
```

Target-based scans refuse to run without `--confirm-authorized`, the command-line
acknowledgment that you have explicit permission to test the target.

Generate a professional audit report from any scan export:

```bash
python cli.py recon example.com --confirm-authorized --json scan.json
python cli.py report scan.json --format html --title "Audit client X"   # or md / pdf
python cli.py doctor        # verify the environment (required vs optional components)
```

`report --format pdf` requires `reportlab`; without it the CLI falls back to HTML
(which opens in any browser, including a phone). The only *required* dependency of
the CLI is `httpx`.

## XSS Hunter

A dedicated standalone tool for reflected-XSS discovery: `backend/xssscan.py`,
standard library only (zero dependencies), usable even where `httpx` is not installed:

```bash
cd backend
python xssscan.py "http://10.0.0.5/search?q=test" --confirm-authorized --json xss.json
python xssscan.py "http://10.0.0.5/search" --data "q=x&page=1" --confirm-authorized
python xssscan.py "http://10.0.0.5/search?q=x" --confirm-authorized --report html
python cli.py report xss.json --format html --title "XSS audit"   # full report from the export
```

How it works — strictly non-destructive:

1. **Reflection**: injects a unique inert marker (`sx……`) in each query parameter and
   each discovered form field; no executable payload is ever sent.
2. **Context analysis**: classifies each reflection (HTML body, attribute, tag,
   `<script>` block) to determine how dangerous it is.
3. **Escape probing**: sends benign special characters (`"'><>(){}`) and checks which
   survive unescaped — breakout characters mean real exploitability.
4. **Verdict**: `critical` (script context), `high` (attribute/HTML breakout),
   `medium` (partial escaping), `info` (escaped or not reflected), with CVSS and fixes.

Guards: `--confirm-authorized` required, request budget (`--max-requests`), delay
between requests (`--delay`), bounded parameters and forms.

## Security model

- **Authorization gate**: a scan is refused unless the project is flagged `authorized` with a reference AND the target matches the project whitelist (exact or wildcard).
- **Authentication**: JWT (HS256) with expiry; passwords stored as PBKDF2-HMAC-SHA256 (240k iterations, per-user salt).
- **Rate limiting**: sliding window per IP (API) and per user (scans).
- **Audit trail**: registration, logins, project/target changes, every scan start/completion/failure and report generation.
- **Non-destructive by design**: connect-scans and GET requests only, bounded concurrency and timeouts, no credential collection, no exploitation.
- All security primitives (hashing, JWT, rate limiting) are implemented with the Python standard library to minimize supply-chain surface.

## Tests

```bash
cd backend
python -m pytest -q     # 32 tests: security core, API, whitelist, scanners, reports
```

## Configuration

See `.env.example`. Key variables: `SECRET_KEY`, `DATABASE_URL` (SQLite default; use a
PostgreSQL URL in production), `SCAN_TIMEOUT_SECONDS`, `SCAN_RATE_LIMIT`,
`REQUIRE_EXPLICIT_AUTHORIZATION` (leave `true`), `MISTRAL_API_KEY` (optional LLM assistant).
