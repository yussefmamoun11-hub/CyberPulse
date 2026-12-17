# CyberPulse Release Validation

- Validation date: 2026-12-17 00:42 UTC
- Release branch: release/cyberpulse-day3-20261217-020433
- Commit validated: 2a017186f7a289a40029462b39b179c7a4fad695
- Isolated Docker Compose project: cyberpulse-release-20261217-023214

## Automated validation

- Ruff: passed in the closeout pipeline.
- NLP: 142 tests passed.
- Backend: 257 tests passed; 9 deprecation warnings were reported.
- Frontend: TypeScript typecheck passed; 52 tests passed; production build passed.
- Database: isolated PostgreSQL started healthy and all recorded Alembic migrations completed.
- Docker: API, NLP, PostgreSQL, Redis, Celery worker, and Celery beat containers started; PostgreSQL, Redis, and NLP reported healthy.
- API and NLP health and OpenAPI endpoints responded successfully.
- Frontend Dashboard route returned successfully through Vite preview.
- Manual authenticated Dashboard rendering was confirmed by the operator before this report was generated.

## Non-blocking warnings

- Backend tests emitted Starlette deprecation warnings for the legacy HTTP 422 constant.
- Vite reported a production JavaScript chunk larger than 500 kB; the build nevertheless completed successfully.
- Compose emitted a REDIS_PORT interpolation warning during setup. The isolated Redis container and dependent services reached their recorded healthy/running states; verify host-side Redis port publishing separately if it is needed for local tooling. Container-to-container service connectivity is the intended runtime path.

## Runtime endpoints

- API: http://127.0.0.1:47517
- NLP: http://127.0.0.1:46853
- Dashboard preview: http://127.0.0.1:47107/dashboard

Runtime secrets and model artifacts remain local-only and are excluded from Git. No source worktree, existing Docker project, or volume was removed.

Remote: https://github.com/yussefmamoun11-hub/CyberPulse.git
Validation log: /home/mamoun/.local/state/cyberpulse-release/cyberpulse-release-20261217-023214/closeout.log

## Authenticated UI smoke-test and known operational limitations

- Authenticated login and the main application pages were opened successfully.
- The current release database has no registered assets, findings, alerts, evidence, or remediation records. Empty states are displayed correctly.
- The vulnerability page displays 1,858 records. Some entries are labeled "Evidence Test Vulnerability" and should be reviewed before treating the displayed dataset as production-clean.
- CISA KEV reports a successful synchronization.
- NVD reports a failed background-task enqueue. OSV and GitHub Security Advisories have not yet been synchronized.
- These limitations do not change the recorded automated test results, but provider synchronization, operational data onboarding, and dataset cleanup remain follow-up tasks before production use.
