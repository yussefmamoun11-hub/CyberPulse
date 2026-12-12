# CyberPulse Day 2 — Platform Completion Handoff

**Working branch:** `yussef/platform-completion`  
**Original Basel branch:** `basel/platform-engineering`  
**Handoff purpose:** Continue and complete the Backend/platform Day 2 package without overwriting Basel's work or mixing in the NLP implementation branch.

## 1. Branch lineage and safety

The completion branch was created from the verified Basel branch head:

- Basel base commit: `706c38eb913287ee195701a369082f9d8eda7954`
- Branch lineage: the completion branch was created directly from Basel base commit `706c38eb913287ee195701a369082f9d8eda7954`. Check the live compare/PR status before merge rather than relying on a static ahead/behind count.
- The completion branch contains the Basel snapshot plus additive implementation, test, documentation and CI changes.
- The `basel/platform-engineering` branch itself was not force-updated or rewritten.
- Do not merge `yussef/nlp-engineering` into this branch without a reviewed integration plan; the two branches have separate ownership/history.

Refresh the latest handoff branch with:

```powershell
git switch yussef/platform-completion
git pull --ff-only origin yussef/platform-completion
git status --short
```

## 2. Platform work completed on the continuation branch

### Task 02 — Authentication and user management

- Registration, login, JWT validation and current-user retrieval retained.
- Added current-user profile update and password update endpoints.
- Tests cover invalid tokens, profile update, password change and password rejection behavior.
- Private resource routes use the authenticated user rather than trusting a body-supplied owner ID.

### Task 03 — Asset management

- Added search across asset name, hostname and IP.
- Added type, environment and criticality filters with bounded pagination.
- Added PATCH partial updates while retaining existing PUT behavior.
- Added tests for search/filter behavior and partial updates.

### Task 04 — Technology and software versions

- Reused the existing Technology and SoftwareVersion models.
- Added asset-technology association create/list/remove endpoints.
- Added duplicate association protection and owner-scoped asset checks.
- Added partial `PATCH` update endpoints for Technology and SoftwareVersion while preserving existing full `PUT` compatibility.
- Added tests for association operations, partial updates, empty-patch rejection and cross-user asset ownership.

### Task 05 — Vulnerabilities and findings

- Added the persisted four-state `applicability_status` field and an additive Alembic migration.
- Preserved the separate Finding workflow `status`.
- Added provider advisory detail schemas.
- Added `GET /api/v1/vulnerabilities/by-cve/{cve_id}` returning the canonical vulnerability and provider advisories with source provenance.
- Added `GET /api/v1/assets/{asset_id}/findings`.
- Added `PATCH /api/v1/findings/{finding_id}` for partial updates while retaining PUT compatibility.
- Added tests for CVE provenance, asset-scoped Findings, partial updates and ownership.

### Task 06 — Evidence

- Existing Evidence create/list/retrieve endpoints and tests retained.
- Finding ownership is checked before evidence access or creation.

### Tasks 07–08 — Threat intelligence and background jobs

Four independent adapters are present:

- NVD
- CISA KEV
- OSV
- GitHub Security Advisories

The GitHub adapter was corrected to parse the real API's `references` string-list format as well as object-shaped references. A regression test covers both forms.

Live checks completed on 2026-12-12:

| Provider | Live HTTP/parse check |
|---|---:|
| NVD | 5 records parsed |
| CISA KEV | 1,826 records processed by Celery |
| OSV | 6 records parsed |
| GitHub Security Advisories | 5 records parsed |

CISA KEV was also verified end-to-end through the API, Redis, Celery worker and PostgreSQL:

- Worker ping: online.
- Job status: `success`.
- Processed: 1,826.
- Failed: 0.
- Persisted CISA KEV ProviderAdvisory rows: 1,826.

The other three providers were verified with bounded live fetch/parse requests, not a full catalog synchronization through Celery. Worker-path tests now exercise fetch/query, persistence, status updates and provider cleanup for NVD, CISA KEV, OSV and GitHub Advisories. A full initial NVD catalog sync and full GitHub catalog sync have not been run as a live production-scale exercise.

NVD synchronization now uses the persisted provider checkpoint after the first full sync, sends incremental `lastModStartDate`/`lastModEndDate` queries with a five-minute overlap, splits windows to no more than 120 days, and advances the checkpoint only when all fetched records persist successfully. Initial offset pagination is ordered with `sortBy=publishDate`, following the [NVD CVE API guidance](https://nvd.nist.gov/developers/vulnerabilities) to reduce the risk of missing newly published CVEs while an initial catalog is being populated. NVD pagination applies a rate-aware delay (shorter when an API key is configured) and the NVD Celery task has dedicated extended limits. Unit tests cover first-run behavior, incremental windows, naive timestamps, safe initial ordering, rate limiting, persistence checkpoint safety and task limits.

### Tasks 09–10 — Alerts and remediation

- Existing authenticated Alert CRUD/acknowledgement and remediation-record APIs retained.
- Remediation updates preserve source distinctions and completion timestamps.
- Existing backend tests cover the established operations.

### Task 11 — Chat Backend APIs

Added authenticated persistent conversation APIs:

- `POST /api/v1/chat/conversations`
- `GET /api/v1/chat/conversations`
- `GET /api/v1/chat/conversations/{conversation_id}`
- `GET /api/v1/chat/conversations/{conversation_id}/messages`
- `POST /api/v1/chat/conversations/{conversation_id}/messages`

Behavior:

- Conversations and message history are scoped to the authenticated user.
- Backend integer conversation IDs remain distinct from opaque NLP conversation string IDs.
- User messages are persisted before the NLP call.
- Assistant messages and updated context are persisted only after validating an NLP response.
- Entity offsets and relation references are validated using the existing NLP adapter.
- The Backend does not fabricate assistant responses when NLP is unavailable or returns invalid data.
- Regression tests cover conversation persistence, assistant response, history, identity separation, unauthorized access, NLP unavailable/timeout, invalid NLP output and unexpected processing errors. The Backend never fabricates assistant output.

The HTTP client is configurable through `NLP_SERVICE_URL`, `NLP_SERVICE_TIMEOUT_SECONDS` and `NLP_SERVICE_INFERENCE_PATH`. The expected contract is documented in [CHAT_API_CONTRACT.md](CHAT_API_CONTRACT.md).

**Known integration dependency:** The separate NLP branch must expose `POST /api/v1/infer` with the documented request/response shape and configure `NLP_SERVICE_URL`. Chat API tests use an injected test client; no live NLP deployment was available during this handoff.

### Task 12 — Frontend foundation and Chat UI

Created `frontend/` with:

- React 19, TypeScript, Vite 8 and Tailwind CSS 4.
- Shared theme tokens and Tailwind configuration.
- Protected routing, sign-in and session state.
- Shared API client and typed response contracts.
- Shared app layout and navigation.
- Conversation sidebar, new conversation, selection and history restoration.
- Message bubbles, input, typing/loading state, error handling and duplicate-send prevention.
- Reserved Dashboard route/module.

The Chat UI calls the real Backend Chat API. When the Backend returns an NLP service error after persisting a user message, the UI reloads history rather than displaying a made-up assistant result.

Added Vitest Chat API contract tests for conversation listing/creation, history retrieval, message submission, Backend error propagation and network failures. Frontend CI now runs the tests, TypeScript validation and production build.

### Task 13 — Dashboard data APIs

Added seven authenticated endpoints:

- `GET /api/v1/dashboard/overview`
- `GET /api/v1/dashboard/severity-distribution`
- `GET /api/v1/dashboard/applicability-distribution`
- `GET /api/v1/dashboard/asset-exposure`
- `GET /api/v1/dashboard/recent-findings`
- `GET /api/v1/dashboard/recent-alerts`
- `GET /api/v1/dashboard/threat-intelligence-status`

Counting definitions, filters, pagination and global provider-status limitation are documented in [DASHBOARD_API_CONTRACT.md](DASHBOARD_API_CONTRACT.md). The Dashboard UI panels remain Yussef's work on `yussef/dashboard`.

### Task 14 — Testing, documentation and handoff

- Added/updated the Backend and Frontend CI workflows.
- Added Chat API and Dashboard API contracts.
- Updated root README and environment examples.
- Added this platform handoff record.
- Backend CI validates database migrations, the complete pytest suite and `docker compose config -q`.
- Frontend CI validates Chat API service tests, TypeScript and the production build.
- Latest run URLs and exact pass counts are recorded below after the final commit is green.

## 3. Database changes

Migration added:

- Revision: `c7f1a2d9e640`
- File: `backend/alembic/versions/c7f1a2d9e640_add_finding_applicability_status.py`
- Adds indexed, non-null `findings.applicability_status` with legacy default `unknown`.
- Existing Finding workflow status remains independent.

No new database migration was required for Chat or Dashboard because the Conversation, Message, Finding, Alert, BackgroundJob and other required models already existed.

Apply all migrations:

```powershell
docker compose exec api alembic upgrade head
```

## 4. Environment variables

Root `.env.example` includes the following relevant settings:

- Database connection and `SECRET_KEY`.
- `NVD_API_KEY`, `GITHUB_TOKEN`.
- Threat-intelligence request timeout.
- Celery/Redis broker, result backend and retry limits.
- `NLP_SERVICE_URL`.
- `NLP_SERVICE_TIMEOUT_SECONDS`.
- `NLP_SERVICE_INFERENCE_PATH`.

The Docker Compose API service receives the NLP service settings. Do not add real credentials to Git.

## 5. Run commands

### Backend via Docker Compose

```powershell
Copy-Item .env.example .env
# Set a strong SECRET_KEY and any required provider/NLP settings in .env
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
docker compose exec -T api pytest -q
```

### Frontend

```powershell
Set-Location frontend
Copy-Item .env.example .env
npm install
npm run typecheck
npm test
npm run build
npm run dev
```

See root [README.md](../README.md) for full setup details.

## 6. Verification record

### Locally reported by the operator

- 178 Backend tests passed before the GitHub provider regression test.
- 179 Backend tests passed after the GitHub Provider fix.
- 188 Backend tests passed after CVE provenance and asset-technology association tests.
- Threat intelligence live checks and the CISA PostgreSQL row count are listed above.

### GitHub Actions

- Backend CI succeeded after the Chat API test suite was introduced (commit `19ab5450795bf64517c8487707478e744744dc1a`).
- Backend CI succeeded after Dashboard APIs and Dashboard tests were introduced (commit `05c74521d614d3d920655e3a1bc33b9c4b61eebd`).
- Frontend CI succeeded on commit `32f1b73a830ec43fe2342b613e01bcc0a93eca75`.
- Backend CI: `https://github.com/yussefmamoun11-hub/CyberPulse/actions/runs/48991848713` on implementation commit `227341ed3cea21327f37f0daecec8b03f2d306a0`: **225 passed**, 10 warnings; Alembic migration and Docker Compose validation succeeded.
- Frontend CI: `https://github.com/yussefmamoun11-hub/CyberPulse/actions/runs/48991598818` on commit `e977c859ce83aead5c57f7e1913e8305f01c2c38`: Vitest Chat API service tests, TypeScript validation and production build all succeeded.

## 7. Known limitations and remaining integration work

1. A live NLP server was not available; configure `NLP_SERVICE_URL` after Yussef exposes the agreed inference endpoint.
2. The shared Chat workflow and asset-aware vulnerability workflow remain end-to-end integration tasks between Backend and NLP.
3. The dedicated Dashboard panels, charts, filters and responsive UI belong to Yussef on `yussef/dashboard`; the current platform branch provides the frontend foundation and live data APIs only.
4. Frontend CI validates typechecking and production build; browser-level end-to-end testing remains to be added.
5. The current frontend stores the short-lived bearer token in `sessionStorage`; production should review the threat model and consider a Backend-managed HttpOnly-cookie/BFF approach.
6. Local cross-origin production deployment needs an explicit CORS configuration; local Vite development uses a same-origin proxy.
7. Technology/Vulnerability catalog records and BackgroundJobs are shared platform data in the current schema. A production role/administrative policy for shared catalog writes and global job control should be agreed before multi-tenant production use.
8. CISA KEV live persistence is proven. NVD, OSV and GitHub Advisories were live fetched and parsed with bounded page/package queries. Provider worker execution is covered by deterministic tests; a full production-scale initial NVD catalog sync and full GitHub catalog sync have not yet been run live. The first NVD sync can take materially longer because it imports the existing catalog; the configured worker task has an extended limit and rate-aware pagination.

## 8. Boundary for Yussef's next work

After the latest Backend CI is green and the handoff branch is pulled locally:

1. Verify Day 1 NLP baseline on `yussef/nlp-engineering`.
2. Implement the agreed `POST /api/v1/infer` NLP interface and full NLP Tasks 15–23.
3. Create `yussef/dashboard` from the handed-off frontend foundation.
4. Implement Dashboard Tasks 24–27 inside `frontend/src/features/dashboard/`.
5. Execute shared integration Tasks 28–31 before claiming Day 2 final completion.

Backend completion does not imply the full Day 2 platform is complete. Shared end-to-end tests and the Yussef NLP/Dashboard deliverables remain release acceptance dependencies.
