# CyberPulse — System Architecture

**Architecture baseline:** integrated academic / portfolio application  
**Integration target:** \`main\`

> This document describes the current repository implementation and its explicit trust boundaries. It is not a production security certification.

## 1. Design principles

1. **One source of truth:** PostgreSQL owns durable application state. The frontend and NLP service do not write directly to application tables.
2. **Evidence before conclusions:** provider advisories, canonical vulnerabilities, asset findings, assessment events, evidence, remediation, and verification are separate concepts.
3. **Fail closed on uncertainty:** incomplete product identity, unsupported version comparison, conflicting rules, and missing evidence must not be silently converted into a negative or confirmed outcome.
4. **Bounded asynchronous work:** provider synchronization and scheduled monitoring run through Celery/Redis instead of blocking interactive requests.
5. **Explicit service contracts:** Backend/NLP HTTP requests and responses are validated before application data is persisted.
6. **Ownership at the API boundary:** user-owned assets and related findings/evidence are scoped to the authenticated Backend user.

## 2. System context

\`\`\`mermaid
flowchart LR
    Analyst["Security analyst"] --> Browser["React / TypeScript"]
    Browser -->|"JWT-protected REST"| API["FastAPI Backend"]
    API --> DB[("PostgreSQL 16")]
    API --> Redis[("Redis 7")]
    Beat["Celery Beat"] --> Redis
    Redis --> Worker["Celery worker"]
    Worker --> DB
    Worker --> Providers["Threat-intelligence adapters"]
    Providers --> NVD["NVD"]
    Providers --> CISA["CISA KEV"]
    Providers --> OSV["OSV"]
    Providers --> GHSA["GitHub Advisories"]
    API <-->|"Validated HTTP contract"| NLP["NLP service"]
    NLP --> Models["Model artifacts + rule pipelines"]
\`\`\`

The browser does not connect directly to PostgreSQL, Redis, provider APIs, or model artifacts.

## 3. Runtime components

| Component | Responsibility | Authority / state |
|---|---|---|
| React + TypeScript | Login, protected navigation, Dashboard, inventory, threat intelligence, assessment review, verification, Chat UI | UI only; current auth token is held in browser session storage |
| FastAPI Backend | Authentication, ownership checks, API contracts, domain orchestration, persistence, provider/NLP adapters | Owns application records |
| PostgreSQL 16 | Users, assets, technology/software versions, advisories, vulnerabilities, findings, evidence, alerts, remediation, verification, messages, jobs, and assessment events | Primary durable system of record |
| Redis 7 | Celery broker/result backend and rate-limit windows | Infrastructure state; not the domain source of truth |
| Celery worker | Provider synchronization, advisory maintenance, proactive monitoring tasks | Executes bounded asynchronous work and persists outcomes through Backend services/models |
| Celery Beat | Publishes periodic jobs to the broker | Scheduler only; not a second domain-state writer |
| NLP FastAPI service | Intent/entity/relation inference, conversation context, applicability and Day 3 intelligence contracts | Inference only; no direct application database writes |

The integrated Compose topology includes Backend, PostgreSQL, Redis, NLP, Celery worker, and Celery Beat. The frontend runs separately through Vite during local development.

## 4. Backend domain boundaries

The Backend is the identity, orchestration, and persistence boundary.

- **Identity and access:** registration, login, token verification, user profile, protected route dependencies.
- **Asset inventory:** assets, technologies, software versions, and associations.
- **Threat intelligence:** provider adapters, normalization, provenance, synchronization state, advisory catalog.
- **Vulnerability management:** canonical vulnerability records, asset-scoped findings, applicability, evidence.
- **SOC operations:** alerts, assessment events, background jobs, and monitoring activity.
- **Remediation lifecycle:** recommendations, planned remediation records, and independent verification.
- **Analyst conversations:** persisted messages and the NLP adapter.
- **Dashboard aggregation:** user-scoped operational data plus platform-level provider sync status where the underlying job model is global.

Route handlers validate HTTP input and identity. Domain behavior and external calls belong in services/adapters. SQLAlchemy models and Alembic migrations define durable state.

## 5. Threat-intelligence and finding lifecycle

\`\`\`mermaid
flowchart TD
    Provider["External provider"] --> Adapter["Provider adapter"]
    Adapter --> Normalize["Normalize + preserve provenance"]
    Normalize --> Advisory[("Provider advisory")]
    Advisory --> Canonical["Canonical CVE / vulnerability"]
    Inventory[("Asset + software inventory")] --> Match["Product and version correlation"]
    Canonical --> Match
    Match -->|"Supported exact match"| Finding[("Asset finding")]
    Match -->|"Ambiguous / incomplete"| Review["Unknown / analyst review"]
    Finding --> Evidence[("Evidence")]
    Finding --> Alert["Alert workflow"]
    Finding --> Remediation["Remediation recommendation"]
    Remediation --> Verify["Independent verification"]
\`\`\`

Key semantics:

- An advisory from NVD, CISA KEV, OSV, or GHSA is not automatically evidence that a specific asset is affected.
- Correlation requires supported product identity and version evidence, such as package/version ranges or applicable CPE evidence.
- Missing/ambiguous identity must remain unresolved or enter analyst review.
- An empty findings view does not prove that the inventory is clean.
- A remediation recommendation is not proof that work was executed.
- Verification requires appropriate technical evidence and does not follow merely from an NLP response.

The documented Backend NVD initial-sync implementation is intentionally limited to a rolling 365-day window split into API-compatible windows. It is not a complete historical NVD catalog import.

## 6. NLP and Chat trust boundary

The NLP service is separately deployable. The Backend retains ownership of the user identity, conversation record, assets, findings, evidence, and remediation records.

Chat processing:

1. The authenticated user sends a message to the Backend.
2. The Backend verifies conversation ownership and persists the user message.
3. The Backend maps its integer conversation key to a distinct opaque NLP conversation identifier.
4. The Backend calls the configured NLP \`POST /api/v1/infer\` endpoint.
5. The Backend validates entity offsets, relation references, response schema, context, and required output fields.
6. The Backend persists the assistant result and updated context only after successful validation.

On NLP timeout, unavailability, or invalid output, the Backend must return a truthful error and must not fabricate an assistant response. The user message may remain persisted according to the Chat API contract.

Identifier rule: the outer Backend conversation ID is an integer database key; the NLP context conversation ID is an opaque string. They must never be cast into one another.

Applicability statuses are distinct: \`affected\`, \`not_affected\`, \`unknown\`, and \`needs_review\`. \`unknown\` is not \`not_affected\`; \`needs_review\` requires analyst attention.

Day 3 orchestration validates asset ownership and finding linkage before calling NLP. Recommendations remain planned/not executed unless separately performed. Verification outcomes require technical evidence before a finding is closed.

Model and dataset metrics must be interpreted against evaluation limitations. Project-authored holdouts and rule-assisted extraction do not establish independent open-world production performance.

## 7. Assessment-event boundary

Authorized demo checks are stored as assessment events with run ID, target, test identity, status, evidence, duration, and recommendation.

Statuses such as \`PASS\`, \`INFO\`, \`REVIEW\`, \`SKIPPED\`, and \`ERROR\` describe check execution. They are not vulnerability severity and do not automatically create confirmed asset findings.

Keep these records separate in Dashboard counters, reports, and public project claims.

## 8. Deployment topology

| Service | Host port | Container port | Internal Compose address |
|---|---:|---:|---|
| Backend API | 8003 | 8000 | \`api:8000\` |
| NLP | 8001 | 8001 | \`nlp:8001\` |
| PostgreSQL | 5436 | 5432 | \`db:5432\` |
| Redis | 6381 | 6379 | \`redis:6379\` |
| Vite development frontend | 5173 | 5173 | Host development process |

Service-to-service calls use Compose names and container ports, not published host ports. The API and worker use the same database and Celery broker settings. Celery Beat schedules work; workers execute it.

Required secrets include a unique database password and high-entropy application signing key. Provider tokens are optional integrations. The root \`.env.example\` contains placeholders only.

## 9. Security and operational controls

Current controls include authenticated API dependencies, user/asset ownership checks, Pydantic request/response validation, Redis-backed rate limiting, explicit NLP adapter validation, Alembic migrations, and container hardening options for API/worker.

Known production-hardening work remains:

- Current browser bearer token storage uses \`sessionStorage\`; consider a Backend-managed HttpOnly, Secure, SameSite cookie/BFF design.
- Deploy behind TLS and configure explicit production CORS/origin policy.
- Store secrets in a managed secret store and define rotation.
- Verify role/authorization boundaries for platform-global provider catalog synchronization and job operations.
- The rate limiter currently fails open if Redis is unavailable; monitor its degraded status and choose a route-specific fail-open/fail-closed policy.
- Define PostgreSQL backup, restore, retention, and migration rollback procedures.
- Add centralized structured logs, metrics, traces, and alerting for API, worker, scheduler, provider failures, and queue lag.
- Add dependency and container-image security scans with ownership for remediation.
- Verify NLP dataset redistribution rights and model artifact provenance before publishing.
- Add isolated cross-service end-to-end tests across frontend, Backend, NLP, Redis, worker, scheduler, and PostgreSQL.

## 10. CI and release gates

The repository keeps separate focused workflows:

| Workflow | Validation |
|---|---|
| Backend CI | PostgreSQL-backed migrations, Backend tests, Docker Compose configuration |
| Frontend CI | \`npm ci\`, TypeScript check, frontend tests, production build |
| NLP CI | dependency install, model training, compile, Ruff, NLP tests |

A passing component workflow does not prove provider synchronization, asset coverage, secure production deployment, or a full user journey. Track those as separate acceptance criteria.

## 11. Related contracts and decisions

- [Dashboard API contract](DASHBOARD_API_CONTRACT.md)
- [Chat API contract](CHAT_API_CONTRACT.md)
- [Dataset release gate](DATASET_RELEASE_GATE.md)
- [Development guide](DEVELOPMENT.md)
- [Security policy](../SECURITY.md)

Architecture decisions:

| Decision | Rationale |
|---|---|
| PostgreSQL is the system of record | Avoids multiple writers and inconsistent application state |
| NLP is a separate inference service | Isolates model dependencies while Backend retains identity and persistence |
| Advisories and findings are separate | A provider advisory does not prove a specific asset is affected |
| Four applicability states are explicit | Preserves uncertainty and analyst review |
| Assessment events are separate from findings | A test result is not automatically a vulnerability verdict |
| Celery/Redis handle asynchronous work | Keeps provider operations away from interactive request latency |


## 12. Runtime hardening baseline

The local Compose host-published ports for API, NLP, PostgreSQL, and Redis default to loopback-only. This is a host exposure setting; container-to-container traffic continues through the internal Compose network and service ports. Remote access requires an explicit bind-address override and network controls.

The NLP inference process runs as an unprivileged `cyberpulse` user after model artifacts are built into the image. Compose applies `no-new-privileges` and drops Linux capabilities for the NLP service, matching the API/worker baseline.

When `APP_ENV=production`, Backend startup enforces a minimum signing-key length, rejects known sample/default signing keys and database URLs, requires rate limiting to remain enabled, and disables Swagger, ReDoc, and OpenAPI schema routes. The Backend adds defensive response headers and `Cache-Control: no-store` to its responses.

These controls reduce accidental exposure but do not complete production readiness. TLS, managed secret storage/rotation, browser session redesign, authorization review, backup/restore, observability, and security testing remain separate release gates.
