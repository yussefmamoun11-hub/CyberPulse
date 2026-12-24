# Development Guide

## Toolchain

| Area | Required / recommended |
|---|---|
| Backend | Python 3.11+, PostgreSQL 16 |
| Frontend | Node 20.19+ or 22.12+ |
| NLP | Python 3.12, spaCy English base model |
| Infrastructure | Docker Compose, Redis 7 |
| Source control | Git |

The Backend and NLP use different Python baselines by design. Keep their virtual environments isolated.

## Clone and configure

\`\`\`bash
git clone https://github.com/yussefmamoun11-hub/CyberPulse.git
cd CyberPulse
cp .env.example .env
\`\`\`

Replace the database password and application signing key before starting the stack. Never commit the local \`.env\` file.

## Start infrastructure

\`\`\`bash
docker compose config -q
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
\`\`\`

Check:

- API: \`http://127.0.0.1:8003/health\`
- API schema: \`http://127.0.0.1:8003/openapi.json\`
- NLP: \`http://127.0.0.1:8001/health\`

The Backend health route checks database connectivity. The NLP health route verifies that its inference pipeline and model artifacts can be loaded. Redis and PostgreSQL have independent Compose health checks.

## Frontend workflow

\`\`\`bash
cd frontend
npm ci
npm run typecheck
npm test
npm run build
npm run dev
\`\`\`

If Vite is running on the host/WSL and the API is published by Compose on port 8003, set \`VITE_API_PROXY_TARGET=http://127.0.0.1:8003\` in \`frontend/.env.local\`. If Vite is inside the Compose network, use the API service name and internal port.

Do not use a stale developer-specific Docker container name as the default proxy target. Prefer a host override or a documented service name.

## Backend workflow

\`\`\`bash
cd backend
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
alembic upgrade head
pytest -q
\`\`\`

Tests create and delete records. Use a disposable database, not a production or personal working database.

## NLP workflow

\`\`\`bash
python -m venv .venv-nlp
source .venv-nlp/bin/activate
python -m pip install --upgrade pip
python -m pip install -r nlp_engine/requirements.txt
python -m spacy download en_core_web_sm
python -m compileall -q nlp_engine
ruff check nlp_engine
pytest -q nlp_engine/tests
\`\`\`

The Compose NLP image rebuilds the tracked project model artifacts at image build time. Training may take longer than a Backend or Frontend-only build. Do not commit locally generated model binaries unless the dataset/model release policy explicitly permits them.

## CI workflow map

- \`.github/workflows/backend-ci.yml\`: installs Backend dependencies, migrates PostgreSQL, runs Backend tests, and validates Compose configuration.
- \`.github/workflows/frontend-ci.yml\`: installs with \`npm ci\`, runs TypeScript checks, tests, and production build.
- \`.github/workflows/nlp-ci.yml\`: installs NLP dependencies, trains project models, compiles modules, runs Ruff, and executes NLP tests.

Workflows are path-filtered and branch-filtered. A change that affects a shared contract must ensure the relevant workflow is triggered; documentation-only changes may not run component tests unless the path filters include them.

## Cross-service validation

For changes crossing service boundaries:

1. Validate the Backend request/response schema.
2. Validate the NLP API schema and opaque conversation identifier behavior.
3. Test Backend timeout and unavailable-service responses.
4. Verify ownership checks before calling NLP.
5. Confirm that invalid or incomplete inference output is not persisted.
6. Validate applicability, remediation, and verification states with explicit evidence.
7. Run a Compose smoke test with PostgreSQL, Redis, Backend, NLP, worker, and scheduler.

## Operational cautions

- Provider synchronization depends on external API availability, quotas, and configured credentials.
- NVD first-sync behavior currently uses a bounded recent-data import and should not be represented as a complete historical catalog.
- The Backend Redis rate limiter currently fails open when Redis is unavailable and emits a degraded response header.
- Compose host-published ports are intended for development. Keep database, broker, and inference interfaces on trusted networks in any shared deployment.
- Preserve named database volumes unless the data is intentionally disposable.

## Troubleshooting

| Symptom | Checks |
|---|---|
| API health returns 503 | Confirm PostgreSQL health, \`DATABASE_URL\`, and migrations |
| Rate-limit header reports unavailable | Check Redis reachability and \`RATE_LIMIT_REDIS_URL\` / broker configuration |
| Chat returns 503 or 504 | Confirm NLP health, service URL, path, timeout, and Compose DNS |
| NLP health returns 503 | Confirm trained artifacts exist and model loading succeeds |
| Frontend API requests fail | Check Vite proxy target and host-vs-container network context |
| Provider sync fails | Check provider credentials, network access, API quota, and job error details |
| Migration fails | Inspect current Alembic revision and validate against a disposable database |


## Production-oriented defaults

The Compose file binds host-published API, NLP, PostgreSQL, and Redis ports to `127.0.0.1` by default. Container-to-container traffic continues through the internal Compose network and service ports.

For a deliberate remote demonstration, set a specific `*_BIND_ADDRESS` in `.env` and restrict access with host/network firewall rules. Avoid `0.0.0.0` unless broad host-interface exposure is required and understood.

Set `APP_ENV=production` only after configuring a unique `SECRET_KEY`, a non-placeholder `DATABASE_URL`, and keeping `RATE_LIMIT_ENABLED=true`. In this mode the Backend disables Swagger, ReDoc, and OpenAPI schema routes, and rejects known sample/default secrets during startup.

The NLP image builds its model artifacts during image construction, then runs the inference server as the unprivileged `cyberpulse` user with all Linux capabilities dropped. The API and worker use the same non-root/no-new-privileges baseline.
