# CyberPulse

**CyberPulse** is a cybersecurity intelligence and SOC workflow platform for asset inventory, threat intelligence, vulnerability triage, assessment evidence, and analyst operations.

This repository contains the integrated academic/demo application: a FastAPI backend, PostgreSQL and Redis services, a React dashboard, threat-intelligence catalog and review workflows, and a local Red Team assessment-event pipeline.

> **Project status:** Academic / portfolio demo release. The platform is suitable for demonstrations and further development, but it is not represented as a production-certified security product or a replacement for a full vulnerability scanner.

## What is included

- **Asset and software inventory** — register assets, technologies, and installed software versions.
- **Threat intelligence** — provider integrations and an advisory catalog for sources such as CISA KEV, NVD, OSV, and GitHub Security Advisories, depending on provider sync configuration and availability.
- **Vulnerability workflow** — vulnerability records, asset findings, evidence, alerts, remediation records, and verification workflows.
- **SOC dashboard** — operational overview, recent activity, threat-intelligence status, and dashboard aggregations.
- **Assessment evidence** — persisted Red Team assessment events, assessment activity, and a review queue for checks that need analyst attention.
- **Verification center** — records used to track evidence-backed remediation verification.
- **Analyst workspace and Chat integration** — authenticated application routes and persistent conversation APIs. Full NLP responses require the separate NLP inference service described below.

## Important interpretation of security results

Threat-intelligence advisories are **not automatically asset findings**. CyberPulse only promotes an advisory to an asset finding when the installed software identity and affected version can be matched using supported package/version-range or CPE evidence. Correlation coverage therefore depends on the quality and completeness of the asset inventory. An empty findings view does not prove that an asset has no vulnerabilities.

Assessment events are evidence of checks performed by the authorized demo workflow. A PASS, REVIEW, SKIPPED, or ERROR assessment status must not be presented as a confirmed vulnerability finding by itself.

Run Red Team demonstrations only against systems and assets you own or are explicitly authorized to test.

## Architecture and technology

- **Backend:** Python 3.11+, FastAPI, SQLAlchemy, Pydantic, Alembic, pytest.
- **Data and jobs:** PostgreSQL 16, Redis 7, Celery.
- **Frontend:** React, TypeScript, Vite, Tailwind CSS, and Recharts.
- **Runtime:** Docker Compose.
- **CI:** GitHub Actions for backend migration/tests/Compose validation and frontend typecheck/tests/production build.

## Repository structure

```text
backend/                 FastAPI application, models, schemas, migrations, jobs, tests
frontend/                React application, dashboard, workspace and platform pages
docs/                    API contracts and engineering documentation
reports/                 Selected Red Team demo evidence and closeout reports
.github/workflows/       Backend and frontend CI workflows
docker-compose.yml       PostgreSQL, Redis, API and Celery worker
.env.example             Environment-variable template (no real credentials)
```

## Requirements

- Docker Desktop with Docker Compose, or Docker Engine with the Compose plugin.
- Python 3.11+ for local backend development.
- Node.js 20.19+ or 22.12+ for frontend development.
- Git.

## Configure the environment

Create a local environment file:

```bash
cp .env.example .env
```

Before starting the stack, set unique values for at least:

- `POSTGRES_PASSWORD`
- `SECRET_KEY`

Do not commit `.env`, real API keys, access tokens, passwords, or private keys. The committed `.env.example` contains placeholders only.

Optional integrations:

- `NVD_API_KEY` — NVD API access.
- `GITHUB_TOKEN` — GitHub API access for advisory ingestion.
- `NLP_SERVICE_URL` — base URL of the separately operated NLP inference service.
- `NLP_SERVICE_TIMEOUT_SECONDS` and `NLP_SERVICE_INFERENCE_PATH` — NLP request settings.

## Run the backend stack

From the repository root:

```bash
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
```

With the committed Compose defaults, the host endpoints are:

| Service | Host address |
|---|---|
| Backend API | `http://localhost:8003` |
| Swagger / OpenAPI UI | `http://localhost:8003/docs` |
| Health check | `http://localhost:8003/health` |
| PostgreSQL | `localhost:5436` |
| Redis | `localhost:6381` |
| NLP inference service | `http://localhost:8001` |

The API listens on port 8000 inside the container. Host ports can be changed through `API_PORT`, `POSTGRES_PORT`, and `REDIS_PORT` in `.env`.

To stop containers without deleting the persistent database volume:

```bash
docker compose stop
```

`docker compose down` also removes the containers and network but preserves the named PostgreSQL volume. **Do not use `docker compose down -v` unless you intentionally want to delete the database volume and its contents.**

## Run the frontend

```bash
cd frontend
npm ci
npm run typecheck
npm test
npm run build
npm run dev
```

Vite serves the application at `http://localhost:5173`.

The Vite proxy target is configurable with `VITE_API_PROXY_TARGET`. When Vite runs directly in WSL/on the host while the Compose API publishes port 8003, set this in `frontend/.env.local`:

```dotenv
VITE_API_PROXY_TARGET=http://127.0.0.1:8003
```

When Vite runs inside the same Docker network as the API, use the API container/service address and internal port instead.

## Main application areas

The authenticated frontend includes:

- Dashboard — `/dashboard`
- Chat — `/chat`
- Asset and software inventory — `/assets`, `/software`
- Vulnerabilities, findings, and evidence — `/vulnerabilities`, `/findings`, `/evidence`
- Threat-intelligence workspace and catalog — `/threat-intelligence`, `/threat-intelligence/catalog`
- Assessment activity and review queue — `/evidence/assessment-activity`, `/alerts/review-queue`
- Verification center — `/verification-center`
- Alerts, jobs, remediations, reports, and settings — their corresponding workspace routes.

## Backend development and tests

For local Python development:

```bash
cd backend
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -r requirements.txt
alembic upgrade head
pytest -q
```

For a running Compose API container:

```bash
docker compose exec -T api pytest -q
```

## NLP and Chat integration

The repository includes a separately containerized **CyberPulse NLP service** under `nlp_engine/`. Docker Compose builds the NLP image, trains its reproducible project-authored model artifacts, exposes its health endpoint on `http://localhost:8001/health`, and connects the Backend to it over the internal Compose network at `http://nlp:8001`.

The primary inference contract is `POST /api/v1/infer`. Day 3 intelligence contracts also support evidence-backed applicability assessment, remediation recommendations, and verification assessment. The Backend remains the authority for identity, asset ownership, persisted findings, evidence, remediation records, and verification outcomes. NLP does not write directly to PostgreSQL.

For standalone development, configure `NLP_SERVICE_URL` to the NLP service URL reachable from the Backend process. In Compose, the service URL is supplied internally and should not be changed to a host-published address.

NLP training and evaluation assets are development baselines. The project-authored annotation set is used for reproducible builds; CyberNER and its upstream source corpora remain blocked by the dataset redistribution gate. Generated model binaries and unapproved dataset artifacts are not committed.

## CI workflows

GitHub Actions validate backend migrations, tests, and Compose configuration, and validate the frontend through TypeScript checks, tests, and a production build. The workflows are configured for the integration and active development branches.

## Branch strategy

- `main` — integrated academic/demo release line.
- `basel/platform-engineering` — original shared backend/platform development line.
- `yussef/primary-dashboard` — dashboard and platform-completion implementation branch.
- `yussef/nlp-engineering` — separately developed NLP engine.

Changes should move between branches through reviewed pull requests. Avoid force-pushing shared branches or merging the independent NLP branch without checking its integration contract.
