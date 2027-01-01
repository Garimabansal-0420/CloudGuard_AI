# CloudGuard AI Backend API

Production-grade FastAPI service for ingesting cloud telemetry, scoring anomalies, correlating multi-step incidents, managing alerts, serving MITRE ATT&CK playbooks, and streaming live alerts to the dashboard.

## Stack and Architecture

* **Framework**: FastAPI + Pydantic v2 + Pydantic Settings v2
* **Security**: Argon2id password hashing, HS256 JWT access tokens, DB-backed rotating refresh tokens with reuse detection, RBAC (`viewer`, `analyst`, `admin`), constant-time `X-API-Key` checks, security headers, explicit CORS allowlist, sliding-window rate limiting
* **Storage**: SQLite in WAL mode with foreign keys enabled, versioned schema migrations, and 100% parameterized repositories (zero external database setup needed for local dev)
* **Scoring**: Pluggable `ThreatScorer` protocol using a calibrated multi-signal scorer on day 1 and hot-loading any trained scikit-learn `.joblib` artifact when `MODEL_PATH` is set
* **Real-Time Alerts**: Server-Sent Events (`GET /api/v1/alerts/stream`) pushing new Medium and High alerts live without polling overhead

## Quick Start

From `backend/`:

```bash
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

Interactive OpenAPI docs run at `http://localhost:8000/docs`.

## Endpoints

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness probe |
| `GET` | `/readyz` | Public | Database, playbook, and scorer readiness probe |
| `POST` | `/api/v1/auth/register` | Public | Register user (first user bootstraps `admin`, others default to `viewer`) |
| `POST` | `/api/v1/auth/login` | Public | Authenticate and receive access + rotating refresh token pair |
| `POST` | `/api/v1/auth/refresh` | Refresh token | Rotate refresh token with family reuse detection |
| `POST` | `/api/v1/auth/logout` | Refresh token | Revoke refresh token family |
| `GET` | `/api/v1/auth/me` | Bearer JWT | Return current authenticated user |
| `POST` | `/ingest` or `/api/v1/ingest` | `X-API-Key` or `analyst`/`admin` | Idempotent single or batched event ingestion (`event_id` deduplicated) |
| `GET` | `/api/v1/alerts` | Bearer JWT | Paginated, filterable alert feed (`risk_level`, `status`, `user_id`, `search`) |
| `GET` | `/api/v1/alerts/stream` | Bearer JWT | Live SSE alert stream |
| `GET` | `/api/v1/alerts/{alert_id}` | Bearer JWT | Alert detail with MITRE playbook and correlated timeline |
| `PATCH` | `/api/v1/alerts/{alert_id}` | `analyst` or `admin` | Update alert status, assignee, and resolution note (audit logged) |
| `GET` | `/api/v1/incidents` | Bearer JWT | Correlated multi-step incidents grouped by `correlation_id` |
| `GET` | `/api/v1/incidents/{incident_id}` | Bearer JWT | Incident detail with ordered event timeline |
| `GET` | `/api/v1/metrics/summary` | Bearer JWT | Dashboard KPI counts and scorer mode |
| `GET` | `/api/v1/metrics/timeline` | Bearer JWT | Hourly event counts by risk tier |
| `GET` | `/api/v1/metrics/risky-users` | Bearer JWT | Top risky principals ranked by High alerts |
| `GET` | `/api/v1/playbooks` | Public | All bundled MITRE ATT&CK remediation playbooks |
| `GET` | `/api/v1/playbooks/{technique_id}` | Public | Single playbook lookup |
| `POST` | `/api/v1/chat` | Bearer JWT | Security assistant grounded in live alerts and playbooks |

## Plugging In the Trained ML Model

Set `MODEL_PATH=/path/to/model.joblib` (and optionally `MODEL_BLEND_WEIGHT=0.65`) inside `.env` and restart the server. Models exposing either `predict_proba` (supervised classifiers) or `decision_function` (Isolation Forest) blend automatically with the rule explanations.

## Replay Integration

Once the simulation branch is checked out alongside `backend/`:

```bash
python3 -m simulator.cli replay -u http://localhost:8000/ingest --api-key dev-ingest-key-change-in-production --batch-size 20 --speed 10000
```

## Tests and Linting

```bash
pytest
ruff check app tests
```

## Docker

```bash
docker build -t cloudguard-backend .
docker run -p 8000:8000 -e APP_ENV=production -e JWT_SECRET_KEY=... -e INGEST_API_KEY=... cloudguard-backend
```
