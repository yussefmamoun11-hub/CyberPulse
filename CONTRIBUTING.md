# Contributing

Thanks for contributing to CyberPulse.

## Engineering principles

- Preserve the Backend as the authority for identity, ownership, application records, and durable state.
- Preserve PostgreSQL as the system of record; do not add direct frontend or NLP writes to application tables.
- Treat Redis as infrastructure for queues, rate limiting, and task results, not as durable domain state.
- Keep provider advisories, canonical vulnerabilities, asset findings, evidence, assessment events, remediation records, and verification records semantically distinct.
- Never convert missing or ambiguous product/version evidence into \`not_affected\`.
- Keep Backend/NLP HTTP contracts versioned and validate both request and response shapes.
- Treat NLP output and external provider data as untrusted input.
- Keep dataset provenance and redistribution gates intact.
- Do not add credentials, raw telemetry, production data, or unapproved datasets to commits.

## Runtime baselines

| Component | Baseline |
|---|---|
| Backend | Python 3.11+ |
| NLP | Python 3.12 |
| Frontend | Node 20.19+ or 22.12+ |
| Database | PostgreSQL 16 |
| Cache / broker | Redis 7 |
| Local orchestration | Docker Compose |

Do not silently consolidate the Backend and NLP Python environments without validating their dependency and model compatibility.

## Local checks

Backend (with a disposable PostgreSQL test database configured):

\`\`\`bash
cd backend
python -m pip install -r requirements.txt
alembic upgrade head
pytest -q
\`\`\`

Frontend:

\`\`\`bash
cd frontend
npm ci
npm run typecheck
npm test
npm run build
\`\`\`

NLP:

\`\`\`bash
python -m pip install -r nlp_engine/requirements.txt
python -m spacy download en_core_web_sm
python -m compileall -q nlp_engine
ruff check nlp_engine
pytest -q nlp_engine/tests
\`\`\`

Compose configuration (with required root environment variables set):

\`\`\`bash
docker compose config -q
\`\`\`

## Pull request expectations

Every pull request should describe:

1. The problem and intended behavior.
2. The affected service, data model, API contract, migration, and UI areas.
3. The checks executed and any checks not run.
4. Compatibility impact for existing clients and deployments.
5. Security, privacy, authorization, and data-governance implications.
6. Any environment-variable, migration, model-training, or rollout requirements.

Use the pull request template. Include synthetic or sanitized evidence only.

## Database and migration discipline

- Add Alembic migrations for persistent schema changes.
- Never edit an already-applied migration to change its meaning.
- Validate migrations against a disposable PostgreSQL database.
- Document rollback considerations and any data backfill.
- Keep ownership and foreign-key behavior explicit in destructive operations.

## Cross-service contract discipline

Changes to Chat, applicability, remediation, or verification must be validated across both the Backend adapter and NLP response schema. Test timeouts, unavailable services, invalid payloads, unknown states, and user ownership boundaries. Do not persist an assistant or verification result when its response fails validation.
