# CyberPulse

![Backend CI](https://github.com/yussefmamoun11-hub/CyberPulse/actions/workflows/backend-ci.yml/badge.svg)
![Frontend CI](https://github.com/yussefmamoun11-hub/CyberPulse/actions/workflows/frontend-ci.yml/badge.svg)
![NLP CI](https://github.com/yussefmamoun11-hub/CyberPulse/actions/workflows/nlp-ci.yml/badge.svg)

**CyberPulse** is a cybersecurity intelligence and SOC workflow platform for asset inventory, threat intelligence, vulnerability triage, assessment evidence, remediation workflows, and analyst operations.

It is an integrated academic and portfolio application composed of a FastAPI backend, PostgreSQL, Redis/Celery jobs, a React dashboard, and a separate NLP inference service.

> **Project maturity:** academic / portfolio demo. CyberPulse is not a production-certified security product, a replacement for a full vulnerability scanner, or an autonomous remediation platform.

## Platform capabilities

| Domain | Responsibility |
|---|---|
| Asset inventory | Register assets, technologies, and installed software versions |
| Threat intelligence | Ingest and normalize advisories from configured providers such as CISA KEV, NVD, OSV, and GitHub Security Advisories |
| Vulnerability workflow | Manage canonical vulnerability records, asset-scoped findings, applicability states, and evidence |
| SOC operations | Dashboard aggregations, alerts, assessment-event review, and background jobs |
| Remediation lifecycle | Record recommendations and track evidence-backed verification separately |
| Analyst workspace | Authenticated conversations and a backend-to-NLP inference adapter |
| NLP intelligence | Intent, entity and relation extraction, context handling, and evidence-backed applicability contracts |

Provider integrations depend on their configuration, availability, rate limits, and synchronization state. The presence of a provider adapter does not mean its catalog is fully synchronized.

## Important security semantics

CyberPulse deliberately separates records that are easy to confuse:

- A provider advisory is **not** automatically an asset finding.
- An empty findings page does **not** prove that an asset is free of vulnerabilities.
- Applicability states are distinct: \`affected\`, \`not_affected\`, \`unknown\`, and \`needs_review\`.
- Missing product identity, version evidence, or unsupported matching logic must not be converted into a negative result.
- Assessment statuses such as \`PASS\`, \`REVIEW\`, \`SKIPPED\`, and \`ERROR\` describe checks performed; they are not vulnerability severity labels.
- A remediation recommendation is a plan, not proof that a change was executed.
- A verification result requires appropriate technical evidence. An NLP response alone does not prove that a vulnerability is fixed.

Run Red Team demonstrations only against systems and assets you own or are explicitly authorized to test.

## Architecture at a glance

\`\`\`mermaid
flowchart LR
    Analyst["Security analyst"] --> UI["React / TypeScript"]
    UI -->|"JWT-protected REST"| API["FastAPI Backend"]
    API --> DB[("PostgreSQL 16")]
    API --> Redis[("Redis 7")]
    Beat["Celery Beat"] --> Redis
    Redis --> Worker["Celery Worker"]
    Worker --> DB
    Worker --> TI["Threat intelligence adapters"]
    TI --> NVD["NVD"]
    TI --> CISA["CISA KEV"]
    TI --> OSV["OSV"]
    TI --> GHSA["GitHub Advisories"]
    API <-->|"Validated HTTP contract"| NLP["CyberPulse NLP"]
    NLP --> Models["Local models + rules"]
\`\`\`

**System-of-record rule:** PostgreSQL is the durable application source of truth. Redis is used for queues, rate limiting, and task results. The NLP service performs inference but does not write application records directly to PostgreSQL.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component boundaries and data flows.

## Repository structure

\`\`\`text
backend/                 FastAPI application, domain services, models, migrations, tests
frontend/                React + TypeScript dashboard and analyst workspaces
nlp_engine/              Separate NLP API, training pipelines, evaluation and tests
docs/                    Architecture, API contracts, release gates and handoffs
reports/                 Selected demonstration evidence and closeout reports
.github/workflows/       Backend, frontend and NLP CI workflows
docker-compose.yml       Local PostgreSQL, Redis, API, NLP, worker and scheduler
.env.example             Root environment template with placeholders only
\`\`\`

## Requirements

- Docker Desktop with Docker Compose, or Docker Engine with the Compose plugin.
- Python 3.11+ for Backend development.
- Python 3.12 for NLP development.
- Node.js 20.19+ or 22.12+ for frontend development.
- Git.

## Configure the environment

From the repository root:

\`\`\`bash
cp .env.example .env
\`\`\`

Before starting services, replace at least:

- \`POSTGRES_PASSWORD\` with a unique, strong database password.
- \`SECRET_KEY\` with a high-entropy application signing secret.

Optional provider integrations:

- \`NVD_API_KEY\` — NVD API access.
- \`GITHUB_TOKEN\` — GitHub Security Advisories API access.
- \`NLP_SERVICE_URL\` — override the NLP service URL for non-Compose development.

The committed \`.env.example\` contains placeholders only. Never commit \`.env\`, real provider tokens, passwords, private keys, production records, or sensitive telemetry.

## Start the integrated backend stack

From the repository root:

\`\`\`bash
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
\`\`\`

Default host endpoints:

| Service | Host address |
|---|---|
| Backend API | \`http://localhost:8003\` |
| Swagger / OpenAPI UI | \`http://localhost:8003/docs\` |
| Backend health check | \`http://localhost:8003/health\` |
| NLP inference service | \`http://localhost:8001\` |
| PostgreSQL | \`localhost:5436\` |
| Redis | \`localhost:6381\` |

Host-published ports for the API, NLP service, PostgreSQL, and Redis bind to 127.0.0.1 by default. The corresponding *_BIND_ADDRESS variables in .env allow an explicit override for a protected remote demonstration.

Inside the Compose network, services communicate using service names and container ports, for example \`api -> nlp:8001\`, \`api -> db:5432\`, and \`api -> redis:6379\`. Do not replace these internal addresses with host-published ports.

Stop services without deleting the persistent database volume:

\`\`\`bash
docker compose stop
\`\`\`

\`docker compose down\` removes containers and the network but preserves the named PostgreSQL volume. **Do not run \`docker compose down -v\` unless you intentionally want to delete the database volume and its data.**

## Run the frontend

\`\`\`bash
cd frontend
npm ci
npm run typecheck
npm test
npm run build
npm run dev
\`\`\`

Vite serves the application at \`http://localhost:5173\`.

The development proxy target can be overridden with \`VITE_API_PROXY_TARGET\`. When Vite runs directly on the host or inside WSL while Compose publishes the API on port 8003, create \`frontend/.env.local\`:

\`\`\`dotenv
VITE_API_PROXY_TARGET=http://127.0.0.1:8003
\`\`\`

When Vite runs inside the same Docker network as the API, use the API service name and internal port. Do not rely on a developer-specific container name.

## Backend development

\`\`\`bash
cd backend
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
alembic upgrade head
pytest -q
\`\`\`

For tests inside a running Compose API container:

\`\`\`bash
docker compose exec -T api pytest -q
\`\`\`

The Backend test suite uses PostgreSQL-backed fixtures; configure a disposable test database and never point destructive test cleanup at production data.

## NLP development

The NLP service is separately maintained under \`nlp_engine/\`. It exposes \`POST /api/v1/infer\` and the Day 3 applicability, remediation, and verification contracts used by the Backend.

\`\`\`bash
python -m pip install -r nlp_engine/requirements.txt
python -m spacy download en_core_web_sm
python -m compileall -q nlp_engine
ruff check nlp_engine
pytest -q nlp_engine/tests
\`\`\`

The Compose NLP image trains the reproducible project model artifacts from tracked project code and permitted project-authored assets. Dataset redistribution is gated: CyberNER and its upstream source corpora are not approved for redistribution until their exact license and attribution obligations are verified. See [docs/DATASET_RELEASE_GATE.md](docs/DATASET_RELEASE_GATE.md).

## CI and engineering checks

The repository keeps three focused GitHub Actions workflows:

| Workflow | Validation |
|---|---|
| Backend CI | PostgreSQL-backed Alembic migrations, Backend pytest suite, Compose configuration |
| Frontend CI | \`npm ci\`, TypeScript typecheck, Vitest suite, production build |
| NLP CI | Dependency install, model training, Python compilation, Ruff, NLP pytest suite |

The workflows have separate dependency environments and Python baselines: Backend uses Python 3.11; NLP uses Python 3.12; frontend uses Node 22.12. Preserve this separation when changing runtimes.

A passing CI run does not prove provider synchronization, production access controls, or a deployed cross-service user journey. Track those as explicit release acceptance checks.

## Main application areas

The authenticated application includes Dashboard, Chat, asset/software inventory, vulnerabilities/findings/evidence, threat-intelligence catalog, assessment activity, review queue, verification center, alerts, background jobs, remediations, reports, and settings.

For exact API response semantics, read:

- [Dashboard API contract](docs/DASHBOARD_API_CONTRACT.md)
- [Chat API contract](docs/CHAT_API_CONTRACT.md)

## Engineering documentation

- [System architecture](docs/ARCHITECTURE.md)
- [Security policy](SECURITY.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Engineering roadmap](docs/ROADMAP.md)
- [Contribution guidelines](CONTRIBUTING.md)
- [Dataset release gate](docs/DATASET_RELEASE_GATE.md)
- [Existing release validation record](docs/FINAL_RELEASE_VALIDATION.md)

## Branch strategy

- \`main\` — integrated academic/demo release line.
- \`basel/platform-engineering\` — shared Backend/platform development line.
- \`yussef/primary-dashboard\` — Dashboard and platform-completion implementation line.
- \`yussef/nlp-engineering\` — separate NLP engineering line.

Integrate work through reviewed pull requests. Check the API/schema and migration contracts before merging cross-branch work. Avoid force-pushing shared branches or merging an NLP change without validating the Backend/NLP contract.

## Maintainer

**Yussef Mamoun** · [GitHub](https://github.com/yussefmamoun11-hub)
