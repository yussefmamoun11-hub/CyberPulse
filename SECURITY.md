# Security Policy

## Project scope

CyberPulse is an academic and portfolio demonstration platform. It is not a production-certified security product and should not be deployed with real organizational data until the applicable security and operational controls have been reviewed and implemented.

Run Red Team demonstrations only against assets and systems you own or are explicitly authorized to test.

## Security controls present in the current codebase

The current repository includes several security-oriented mechanisms:

- JWT bearer authentication for Backend API routes.
- Password hashing through the configured password-hashing library.
- User-scoped asset and finding access checks.
- Request and response validation through Pydantic/FastAPI schemas.
- Redis-backed route-aware rate-limiting middleware.
- Ownership validation before Day 3 NLP assessment workflows.
- Backend validation of NLP response contracts before application persistence.
- Container hardening options for the API and Celery worker, including dropped capabilities and \`no-new-privileges\`.

These controls are useful layers, not a complete security certification. Confirm the exact route, deployment, and configuration behavior before relying on them.

## Important deployment considerations

1. **Signing secrets:** Replace the placeholder \`SECRET_KEY\` and database password with unique high-entropy values. Use a managed secret store in production.
2. **Transport security:** Terminate TLS at a trusted ingress or reverse proxy. Do not send bearer tokens over untrusted plaintext networks.
3. **Frontend token storage:** The current architecture documents browser \`sessionStorage\` for the access token. Evaluate the XSS exposure and consider a Backend-managed HttpOnly, Secure, SameSite cookie or BFF design before production.
4. **CORS and origins:** Review the deployed frontend/backend origin policy. Use explicit trusted origins rather than broad wildcard policies for authenticated deployments.
5. **Network exposure:** Bind PostgreSQL and Redis to trusted local interfaces or an internal network when host access is not required. Published Compose ports are development conveniences.
6. **Authorization:** Verify analyst/admin role boundaries for platform-global provider synchronization, background jobs, settings, and shared threat-intelligence catalog operations.
7. **Rate limiting:** The Redis limiter currently fails open when Redis is unavailable to preserve API availability. Monitor its degraded status and decide whether sensitive routes require a fail-closed policy.
8. **NLP boundary:** Treat NLP output as untrusted inference. Backend ownership, evidence, source validation, and persistence rules remain authoritative.
9. **Assessment events:** A test status is not a vulnerability verdict. Never create confirmed asset findings or close remediation solely because an assessment or NLP response says so.
10. **Dataset and model governance:** Do not publish raw corpora, derived datasets, model artifacts, or redistributable packages until the relevant licenses, provenance, and release gates are satisfied.

## Sensitive data

Do not commit:

- \`.env\` files, provider tokens, signing keys, passwords, private keys, database dumps, or production connection strings.
- Real user records, raw authentication logs, asset inventories, vulnerability evidence, or packet captures.
- Unapproved datasets, model binaries, or artifacts derived from restricted corpora.

The root \`.gitignore\` excludes several local secrets, model artifacts, datasets, and test logs. Ignore rules do not remove files already tracked by Git or erase historical commits. Review both the current tree and repository history before public release.

## Vulnerability reporting

Do not publish credentials, exploit details, or sensitive records in a public issue. Use GitHub private vulnerability reporting or Security Advisories for this repository when available. Include the affected component, impact, reproduction conditions, and a suggested mitigation without attaching real user data.

## Production readiness

Before production use, complete a documented threat model, role/permission matrix, TLS and origin policy, secure session/token strategy, secret rotation, backup/restore drills, centralized audit logging, dependency and image scanning, dataset/model governance, and end-to-end security testing.


## Applied hardening defaults

The current Compose defaults publish API, NLP, PostgreSQL, and Redis ports on loopback (`127.0.0.1`) only. This reduces accidental LAN-wide exposure on a typical Docker host. Override the corresponding `*_BIND_ADDRESS` values only when remote access is intentional and protected by an appropriate firewall/network boundary.

The NLP container runs its inference process as an unprivileged `cyberpulse` user and drops Linux capabilities with `no-new-privileges` enabled. The Backend API and Celery worker use the same container hardening baseline.

When `APP_ENV=production`, Backend startup rejects known sample/default signing keys, sample/default database URLs, and disabled rate limiting. Interactive Swagger, ReDoc, and OpenAPI schema routes are disabled in production mode. API responses include defensive browser and cache headers.

These controls do not replace TLS termination, a managed secret store, a reviewed role/permission matrix, secure browser session design, or production monitoring. The current frontend bearer-token storage model remains unchanged in this hardening pass.
