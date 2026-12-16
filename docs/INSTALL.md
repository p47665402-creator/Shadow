# Installation guide

## Prerequisites
- Python 3.12+ and Node 22+ (manual mode), **or** Docker + Docker Compose
- No external dependencies at runtime: the backend works fully offline (NVD/crt.sh/LLM calls are optional enrichments)

## Option A — Docker (recommended)

```bash
git clone <repository-url> shadow-x && cd shadow-x
cp .env.example .env
# Edit .env: set SECRET_KEY (long random string) and ADMIN_PASSWORD
docker compose up --build -d
```

- Web UI: http://localhost:8080
- API: http://localhost:8000/api/health (internal), OpenAPI docs: http://localhost:8000/docs
- Data persists in the `shadowx-data` volume.

To add `nmap` to the backend container, extend `backend/Dockerfile`:

```dockerfile
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
```

## Option B — Manual

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY="a-long-random-secret"          # Windows: set SECRET_KEY=...
export ADMIN_PASSWORD="Choose-Strong-Pass1"
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

For production, build the frontend (`npm run build`) and serve `dist/` behind a reverse proxy
routing `/api/` to the backend (see `frontend/nginx.conf`).

## Database
- Default: SQLite at the path in `DATABASE_URL` (`sqlite:///./shadowx.db`).
- PostgreSQL: set `DATABASE_URL=postgresql+psycopg://user:pass@host:5432/shadowx` and install `psycopg[binary]`.
- Tables are created automatically on first start; an initial admin account is seeded from `ADMIN_USERNAME`/`ADMIN_PASSWORD`.

## Verification
```bash
cd backend && python -m pytest -q           # 32 tests
curl http://localhost:8000/api/health       # {"status": "ok", ...}
```

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Scan returns 403 "not in the whitelist" | Expected: add the target to the project whitelist after marking the project authorized. |
| 429 on scans | Scan rate limit reached (`SCAN_RATE_LIMIT` per minute by default). |
| NVD/crt.sh sections empty | No outbound network, or the service is rate-limiting you; offline knowledge base still applies. |
| Assistant stays in "offline knowledge base" mode | Set `MISTRAL_API_KEY` to enable the LLM; the offline KB always remains the fallback. |
