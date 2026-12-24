## Summary

<!-- What problem does this change solve? -->

## Scope

- [ ] Backend API / domain services
- [ ] Database model / Alembic migration
- [ ] Frontend
- [ ] NLP API / model / dataset
- [ ] Docker Compose / infrastructure
- [ ] Documentation

## Implementation

<!-- Describe the key design choices and behavior changes. -->

## Validation

- [ ] Backend migration and pytest suite
- [ ] Frontend typecheck, tests, and production build
- [ ] NLP training / compile / Ruff / pytest
- [ ] Compose configuration and service smoke test
- [ ] Cross-service contract tests
- [ ] Not run (explain why)

## Data and security

- [ ] No secrets, raw user data, production logs, or unapproved datasets added
- [ ] Ownership and authorization boundaries reviewed
- [ ] Provider data / NLP output treated as untrusted
- [ ] Applicability and verification claims remain evidence-backed
- [ ] Dataset/model release gates respected

## Compatibility and operations

- [ ] API contracts and frontend consumers updated together
- [ ] Alembic migration added and validated (when schema changes)
- [ ] Environment variables / Compose topology documented
- [ ] Existing branch and CI path filters considered

## Risks and rollout

<!-- Mention operational impact, migration/rollback notes, and follow-up work. -->
