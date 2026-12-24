# Engineering Roadmap

This roadmap distinguishes current implementation from work needed for a more reliable shared deployment.

## P0 — Release and security hygiene

- Verify that production secrets are generated, unique, rotated, and held outside repository files.
- Define a production TLS ingress and explicit CORS/origin policy.
- Replace or formally accept the browser \`sessionStorage\` bearer-token exposure model.
- Review role/permission boundaries for provider sync, global catalog operations, jobs, and administrative settings.
- Define a fail-open versus fail-closed policy for Redis rate limiting by route sensitivity.
- Review committed reports and test artifacts for real user data, tokens, hostnames, or sensitive assessment evidence.
- Add dependency and container-image scanning with an owner for vulnerability triage.

## P1 — Reliability and observability

- Add structured request IDs and correlation IDs across API, Celery tasks, and NLP inference.
- Add metrics for API latency/errors, queue depth, task retries, provider sync age, NLP latency/timeouts, and model load failures.
- Add centralized log retention and redaction rules for secrets, bearer tokens, and sensitive assessment evidence.
- Define database backup/restore and migration rollback procedures and test them.
- Add readiness checks for all required dependencies and distinguish liveness from dependency health.
- Document provider synchronization recovery and idempotency expectations.

## P2 — Cross-service contract and data quality

- Add consumer/provider contract tests for Chat, intent/NER/relation schemas, applicability, remediation, and verification.
- Add integration tests for PostgreSQL, Redis, Celery worker, and scheduler in an isolated Compose project.
- Add synthetic fixtures for ambiguous product identity, version ranges, unsupported ecosystems, and incomplete evidence.
- Track advisory-to-asset correlation coverage and distinguish unassessed inventory from not-affected assets.
- Add data-quality checks for duplicate advisories, stale provider syncs, and incomplete inventory identities.
- Evaluate frontend bundle size and code-splitting opportunities based on actual route usage.

## P3 — NLP/model governance

- Preserve dataset license gates and provenance for all training/evaluation corpora.
- Publish model cards describing training data, scope, baselines, limitations, and known failure modes.
- Separate rule-assisted extraction results from learned-model metrics.
- Evaluate on held-out, leakage-resistant, and independently sourced examples where licensing permits.
- Track model artifact versions, evaluation manifests, and reproducible build inputs.
- Do not interpret high in-domain test scores as proof of open-world production performance.

## P4 — Production readiness

- Complete a formal threat model and risk acceptance record.
- Add security regression tests for tenant isolation, privileged operations, token/session lifecycle, and provider ingestion.
- Define SLOs and incident response runbooks for API, database, broker, providers, and NLP.
- Add staging deployment and rollback gates.
- Require a signed release checklist covering security, data governance, test evidence, observability, recovery, and operator handoff.

A passing component CI workflow is necessary but not sufficient for production readiness.


## P0 — Applied hardening baseline

- [x] Bind Compose-published API, NLP, PostgreSQL, and Redis ports to loopback by default.
- [x] Run the NLP inference container as an unprivileged user.
- [x] Drop Linux capabilities and enable `no-new-privileges` on the NLP container.
- [x] Reject known sample/default production secrets and disabled rate limiting at Backend startup.
- [x] Disable interactive API documentation and OpenAPI schema routes in production mode.
- [x] Add defensive API response headers and no-store caching policy.
- [ ] Move browser bearer tokens out of `sessionStorage` using a tested HttpOnly/Secure/SameSite session or BFF flow.
- [ ] Define explicit production CORS and TLS ingress policy.
- [ ] Move all secrets to a managed store and establish rotation.
