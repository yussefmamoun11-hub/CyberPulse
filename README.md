# CyberPulse

CyberPulse is a cybersecurity intelligence platform for asset inventory, threat intelligence, vulnerability findings, applicability workflows and analyst conversations.

This branch, `yussef/platform-completion`, continues the verified Backend/platform work from `basel/platform-engineering` and adds the remaining platform APIs, Chat integration contract, frontend foundation and Dashboard data APIs. The NLP engine remains independently owned on `yussef/nlp-engineering`; the Dashboard UI feature is intended for `yussef/dashboard`.

## Repository structure

- `backend/` — FastAPI, SQLAlchemy models, Pydantic schemas, Alembic migrations, background tasks and pytest suite.
- `frontend/` — React, TypeScript, Vite and Tailwind CSS application, with protected routing, login and persistent Chat UI.
- `docs/` — Backend/NLP and Dashboard contracts, dataset-rights documentation and platform handoff.
- `.github/workflows/backend-ci.yml` — migrations, Backend tests and Docker Compose validation.
- `.github/workflows/frontend-ci.yml` — TypeScript validation and frontend production build.

## Requirements

- Docker Desktop with Docker Compose.
- Python 3.11+ for local Backend development.
- Node.js 20.19+ or 22.12+ for frontend development.
- PostgreSQL 16 and Redis 7 (provided by Docker Compose).

## Environment setup

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Update `.env` as needed. Set a unique strong `SECRET_KEY`. Never commit `.env`, real API credentials or access tokens.

Optional integration settings:

- `NVD_API_KEY` — NVD API key.
- `GITHUB_TOKEN` — GitHub API token for higher/authorized rate limits.
- `NLP_SERVICE_URL` — base URL of the separate NLP inference service.
- `NLP_SERVICE_TIMEOUT_SECONDS` — inference timeout.
- `NLP_SERVICE_INFERENCE_PATH` — defaults to `/api/v1/infer`.

## Start the Backend

```powershell
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
```

The Backend API is available at `http://localhost:8000`.

Useful endpoints:

- Root: `http://localhost:8000/`
- Health: `http://localhost:8000/health`
- Swagger UI: `http://localhost:8000/docs`
- OpenAPI: `http://localhost:8000/openapi.json`

Stop services without deleting data:

```powershell
docker compose down
```

**Warning:** `docker compose down -v` removes the PostgreSQL volume and permanently deletes the local database contents. Do not use it unless that data is intentionally disposable.

For a custom local port, set `POSTGRES_PORT` in `.env` before starting Compose.

## Backend development and tests

```powershell
Set-Location backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
alembic upgrade head
pytest -q
```

For Docker-based test execution:

```powershell
docker compose exec -T api pytest -q
```

Current Backend platform includes authentication/user profile, asset management, technology/software-version management, vulnerability/finding/evidence APIs, four threat-intelligence provider adapters, Celery/Redis background jobs, alerts, remediation records, persistent Chat endpoints and Dashboard aggregations.

## Frontend development

```powershell
Set-Location frontend
Copy-Item .env.example .env
npm install
npm run typecheck
npm run build
npm run dev
```

The Vite application runs at `http://localhost:5173`. During development, `/api` requests are proxied to `http://127.0.0.1:8000`.

The frontend currently provides login, protected routes, shared navigation, conversation list/history, message sending, loading/error states and a reserved Dashboard route. The detailed Dashboard panels are owned by Yussef on `yussef/dashboard`.

## NLP and Chat integration

The Chat API persists the user's message before invoking NLP. It preserves the integer Backend conversation ID separately from the opaque NLP conversation ID and validates entity offsets/relation references. If NLP is unavailable or returns invalid data, the Backend reports an error and does not create a fabricated assistant response.

The separate NLP service must expose the agreed `POST /api/v1/infer` contract and be configured through `NLP_SERVICE_URL` before full assistant responses work.

See [Chat API Contract](docs/CHAT_API_CONTRACT.md).

## Dashboard API

All Dashboard data endpoints require authentication and use real database records. Findings and alert data are scoped to the current user's assets. Provider sync health is platform-global because the current BackgroundJob model represents shared catalog synchronization.

See [Dashboard API Contract](docs/DASHBOARD_API_CONTRACT.md).

## Database migrations

```powershell
Set-Location backend
alembic upgrade head
alembic check
```

The finding applicability migration adds the fourth state without overloading the Finding workflow `status` field. Existing three-state meanings are preserved.

## Branch ownership

- `basel/platform-engineering` — original Backend/platform ownership.
- `yussef/platform-completion` — verified continuation branch for completing the Backend/platform handoff.
- `yussef/nlp-engineering` — NLP Engine.
- `yussef/dashboard` — Dashboard UI feature module, created from the handed-off frontend foundation.

Do not merge the NLP branch into the Backend completion branch blindly; the branches have distinct ownership and history. Integrate through reviewed pull requests after contract checks.
