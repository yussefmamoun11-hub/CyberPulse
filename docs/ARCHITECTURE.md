# CyberPulse — System Architecture

**Architecture baseline:** integrated academic / portfolio release  
**Repository integration target:** `main`  
**Last reconciled:** 2026-12-21

> This document describes the code and integration boundaries in this repository. It is not a production security certification. Deployment hardening, operational telemetry, data governance, and end-to-end release gates remain explicit production-readiness work.

## 1. Architecture goals

CyberPulse is organized as a security-intelligence platform with a clear separation between the user experience, API/domain services, asynchronous jobs, persistent records, and NLP inference.

The design follows these principles:

1. **One source of truth:** PostgreSQL owns durable application state. The React client and NLP service do not write directly to the database.
2. **Evidence before conclusions:** provider advisories, assessment events, asset findings, and remediation verification are separate records with separate meanings.
3. **Fail closed on uncertainty:** missing product identity, unsupported version comparison, conflicting rules, or incomplete evidence must not be silently converted into a negative or confirmed result.
4. **Bounded asynchronous work:** external provider synchronization and scheduled monitoring execute through Celery/Redis rather than blocking interactive API requests.
5. **Explicit service contracts:** the Backend calls NLP through versioned HTTP contracts and validates responses before persisting assistant output or assessment results.
6. **Ownership at the API boundary:** user-owned assets, findings, evidence, and related records are checked against the authenticated user.

## 2. System context

The analyst uses the web application. The frontend communicates with the Backend API; the Backend coordinates database access, asynchronous work, provider integrations, and the separate NLP inference service.

```mermaid
flowchart LR
    Analyst[Security analyst] --> Browser[React web application]
    Browser -->|Authenticated REST| API[FastAPI Backend]
    API -->|SQLAlchemy| DB[(PostgreSQL)]
    API -->|Enqueue / read job result| Redis[(Redis)]
    Beat[Celery Beat scheduler] --> Redis
    Redis --> Worker[Celery worker]
    Worker --> DB
    Worker --> Providers[Threat intelligence providers]
    Providers --> NVD[NVD]
    Providers --> CISA[CISA KEV]
    Providers --> OSV[OSV]
    Providers --> GHSA[GitHub Advisories]
    API <-->|HTTP inference contract| NLP[CyberPulse NLP service]
    NLP --> Models[Local model artifacts and rules]
```

The browser does not connect directly to PostgreSQL, Redis, external threat-intelligence providers, or NLP model artifacts.

## 3. Runtime components

| Component | Responsibility | Durable state |
|---|---|---|
| React / TypeScript frontend | Login, protected navigation, Dashboard, inventory workspaces, advisory catalog, assessment activity, review queue, verification views, and Chat UI | No authoritative application records; session token is currently held in browser session storage |
| FastAPI Backend | Authentication, ownership checks, API contracts, domain orchestration, dashboard aggregation, event ingestion, correlation, remediation and verification records | PostgreSQL |
| PostgreSQL 16 | Users, assets, technologies, software versions, advisories, vulnerabilities, findings, evidence, alerts, remediation records, verification records, conversations, jobs, and assessment events | Primary source of truth |
| Redis 7 | Celery broker and result backend | Ephemeral queue/result state; not the system of record |
| Celery worker | Provider synchronization, advisory maintenance, and scheduled security-monitoring tasks | Writes job/provider/domain results through Backend models and services |
| Celery Beat | Schedules periodic tasks such as proactive asset monitoring | Schedule configuration is in code/environment; task outcomes are recorded in PostgreSQL |
| NLP FastAPI service | Intent/entity/relation inference, conversation context processing, applicability and Day 3 intelligence contracts | Model artifacts are built or mounted for the service; application records remain in Backend PostgreSQL |

The frontend is run separately by Vite during development. The integrated Compose topology contains the Backend, database, Redis, NLP service, worker, and scheduler. Production frontend hosting should be a static frontend deployment or a separately managed web container behind TLS.

## 4. Backend domain boundaries

The Backend is the application orchestration and persistence boundary. Its main areas are:

- **Identity and access:** registration, login, token validation, current-user profile, and authenticated dependencies.
- **Asset inventory:** assets, technologies, software versions, and their associations.
- **Threat intelligence:** provider adapters, normalization, provider provenance, source synchronization status, and advisory catalog.
- **Vulnerability management:** canonical vulnerability records, asset-scoped findings, applicability state, and supporting evidence.
- **SOC operations:** alerts, acknowledgements, assessment events, background jobs, and monitoring activity.
- **Remediation lifecycle:** recommendations, planned remediation records, and independent verification records.
- **Analyst conversations:** persisted conversations/messages and the adapter to the NLP service.
- **Dashboard aggregation:** user-scoped asset/finding/alert summaries plus platform-level provider synchronization status where the underlying job model is global.

The API route layer validates requests and identity. Domain behavior and external-provider/inference calls belong in services and adapters. SQLAlchemy models and Alembic migrations define persistent state.

## 5. Threat-intelligence and finding lifecycle

A provider advisory is not automatically a finding. The expected data flow is:

```mermaid
flowchart TD
    Provider[External provider] --> Adapter[Provider adapter]
    Adapter --> Normalize[Normalize fields and provenance]
    Normalize --> Advisory[(ProviderAdvisory)]
    Advisory --> Canonical[Canonical CVE / Vulnerability]
    Inventory[(Asset + software inventory)] --> Correlate[Version and product correlation]
    Canonical --> Correlate
    Correlate -->|Supported exact match| Finding[(Asset Finding)]
    Correlate -->|Ambiguous or incomplete| Review[Unknown / needs review]
    Finding --> Evidence[(Evidence)]
    Finding --> Alert[Alert workflow]
    Finding --> Remediation[Remediation recommendation]
    Remediation --> Verify[Independent verification]
```

Important semantics:

- Provider advisories preserve their source identity and provenance.
- A canonical CVE record can have several provider advisories.
- Asset findings require a supported product/version match, such as an exact package identity and affected version range or an applicable CPE match.
- Missing or ambiguous inventory identity must remain unresolved or enter analyst review; it is not proof of safety and must not be promoted to a confirmed finding.
- Evidence records explain the basis for a finding or assessment.
- A remediation recommendation is not proof that a change was executed.
- A user-reported remediation claim is not independent technical verification. Verification must use appropriate technical evidence before a finding is closed.

The current Backend NVD first-sync implementation on the dashboard branch deliberately limits the initial backfill to the most recent 365 days and splits it into API-compatible windows. It is not a full historical NVD catalog import. Do not describe it as one.

## 6. NLP and Chat boundary

The NLP service is a separately deployable inference component. The Backend remains the owner of user identity, conversations, assets, findings, evidence, and remediation records.

The Chat path is:

1. The authenticated user sends a message to the Backend.
2. The Backend persists the user message and resolves the Backend conversation.
3. The Backend maps its integer conversation key to a separate opaque NLP conversation identifier.
4. The Backend calls the NLP `POST /api/v1/infer` contract.
5. The Backend validates the response schema, entity offsets, relation references, applicability states, and context.
6. The Backend persists a validated assistant response and updated context. On timeout, unavailable NLP, or invalid output, it returns a truthful error and does not fabricate an assistant response.

NLP applicability states are distinct: `affected`, `not_affected`, `unknown`, and `needs_review`. `unknown` is not `not_affected`; `needs_review` requires analyst attention.

Day 3 Backend orchestration validates asset ownership and finding linkage before asking NLP for applicability, remediation recommendations, or verification assessments. A remediation recommendation is stored as planned and explicitly marked not executed. A verification assessment does not close a finding by itself.

The NLP service's reported model and dataset metrics must be interpreted against the limitations in its evaluation reports. In particular, project-authored holdouts and rule-assisted extraction are not equivalent to independent open-world production evaluation.

## 7. Assessment-event boundary

Authorized Red Team/demo checks are represented as assessment events with a run ID, target, test identity, status, evidence, duration, and recommendation.

Assessment event statuses such as `PASS`, `INFO`, `REVIEW`, `SKIPPED`, and `ERROR` describe the execution of a check. They are not interchangeable with vulnerability severity and do not automatically create a confirmed asset finding.

Keep these data types separate in Dashboard cards, reports, counts, and public project claims.

## 8. Deployment topology and configuration

The host ports are configurable through environment variables. The current local setup uses these defaults:

| Service | Host port | Container port |
|---|---:|---:|
| Backend API | 8003 | 8000 |
| NLP service | 8001 | 8001 |
| PostgreSQL | 5436 | 5432 |
| Redis | 6381 | 6379 |
| Vite development frontend | 5173 | 5173 |

Within the Compose network, services communicate using service names and container ports (for example, API to `nlp:8001` and API/worker to `db:5432` and `redis:6379`). Host-published ports are for local development and operator access, not service-to-service traffic.

The API and worker must use the same database and Celery broker configuration. The scheduler publishes tasks to the broker; it must not become a second source of domain state.

Required runtime secrets include a unique database password and a high-entropy application signing key. Provider API keys are optional integrations. Values in `.env.example` are placeholders only. Never commit `.env`, provider tokens, model secrets, or private keys.

## 9. Security and operational controls

Current design controls include authenticated API dependencies, user/asset ownership checks, request validation, rate-limit middleware, explicit NLP response validation, database migrations, and container hardening options.

Before describing the deployment as production-ready, close or formally accept at least these operational items:

- Replace or formally assess browser bearer-token storage in `sessionStorage`; consider a Backend-managed HttpOnly, Secure, SameSite cookie/BFF pattern.
- Put public services behind TLS termination and configure an explicit production CORS policy.
- Store secrets in a managed secret store rather than local environment files.
- Define database backup, restore, retention, and migration rollback procedures.
- Add centralized structured logs, metrics, traces, and alerting for API, worker, scheduler, provider failures, and queue lag.
- Define administrative authorization for platform-global provider catalog synchronization and global background jobs.
- Run dependency, container-image, and code security scans in CI; document remediation ownership for findings.
- Verify NLP dataset redistribution rights and model artifact provenance before publishing or shipping datasets/artifacts.
- Run end-to-end tests across the deployed frontend, Backend, NLP service, Redis, worker, and PostgreSQL using isolated test data.

## 10. CI and release gates

The repository CI should validate:

- Backend dependency installation, database migrations, the complete Backend test suite, and Docker Compose configuration.
- Frontend deterministic dependency installation, TypeScript validation, frontend tests, and production build.
- NLP unit tests and model/pipeline smoke validation as a dedicated CI job before a production release.
- Cross-service contract tests for Chat inference, applicability assessment, remediation recommendation, and verification boundaries.

A passing unit/CI suite does not prove live provider synchronization, asset correlation coverage, production authentication hardening, or end-to-end deployment. Record those as separate acceptance checks.

## 11. Architecture decisions

| Decision | Rationale |
|---|---|
| PostgreSQL is the sole durable source of truth | Avoids multiple writers and inconsistent state across services |
| NLP remains a separate inference service | Keeps model lifecycle and dependencies isolated while Backend retains identity and persistence |
| Advisories and findings are separate entities | A CVE existing in a provider feed does not prove that a specific asset is affected |
| Applicability has four explicit states | Preserves uncertainty and analyst review instead of forcing binary conclusions |
| Assessment events are separate from findings | An executed check's status is not automatically a vulnerability verdict |
| Background work uses Celery/Redis | Keeps provider calls and scheduled scans away from interactive request latency |
| Remediation recommendations do not execute automatically | Prevents an NLP recommendation from being mistaken for a performed or verified change |

## 12. Integration and release acceptance

The Basel Day 3 platform work and Yussef Day 2/Day 3 NLP work are now present together on the integration branch, alongside the newer main Dashboard implementation. The integration commit is `76d2fe59ec10404eb707f13d836cede55a8410e1`.

The following GitHub Actions checks passed on that exact commit:

- Backend CI: Alembic migrations, Backend test suite, and Docker Compose configuration.
- Frontend CI: deterministic dependency install, TypeScript validation, frontend tests, and production build.
- NLP CI: dependency install, spaCy base model setup, reproducible model training, package compilation, Ruff, and the NLP test suite.

These checks establish that the integrated source tree builds and passes its automated test suites. They do **not** by themselves establish a production deployment, independent model generalization, complete provider synchronization, or complete asset-correlation coverage.

Remaining operational acceptance items:

- Perform an authenticated browser-level Chat investigation through the Backend to the containerized NLP service, then verify the persisted assistant turn and conversation context.
- Verify asset-aware applicability using a user-owned asset, a linked software version, provider-backed evidence, and exact product/version identity. Ambiguous or unmapped inventory must remain unresolved or require analyst review.
- Improve software inventory CPE/package identity coverage before claiming comprehensive CVE-to-asset correlation. Never assign guessed CPE values.
- Perform a clean test-data reset/seed process for demo runs; do not publish synthetic test rows as live vulnerability findings.
- Verify the integrated Compose stack in a fresh isolated environment, including API, PostgreSQL, Redis, NLP, Celery worker, and Celery Beat.
- Complete production hardening separately: secure token/session handling, TLS and CORS policy, secret management and rotation, backup/restore, observability, dependency/image scanning, and authorization for platform-global operations.

The current NVD initial sync is intentionally limited to a rolling 365-day window and split into API-compatible windows; it is not a full historical NVD catalog import. Provider data present in the catalog must not be described as proof that every installed package has been assessed.

This architecture deliberately distinguishes implemented code, automated verification, live operational acceptance, and production-readiness work.
