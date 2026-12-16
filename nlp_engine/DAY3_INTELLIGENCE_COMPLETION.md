# CyberPulse Day 3 — NLP Intelligence Extension

## Added capabilities

- Live source lookup adapters for NVD CVE API 2.0, CISA KEV JSON, OSV Query API and GitHub Global Security Advisories.
- Source-specific records include provider, retrieval time, source URL, advisory metadata and available affected/fixed-version details.
- Asset-aware applicability assessment accepts the exact product, version, ecosystem, asset ID and CVE IDs. OSV and GitHub package/version query responses can produce exact-version rules only when the provider returned the queried package/version. NVD CPE data and CISA KEV exploitation status remain evidence/context and do not independently prove package-version applicability.
- Four-state matching continues to use the existing fail-closed matcher: `affected`, `not_affected`, `unknown`, `needs_review`.
- Remediation endpoint provides source-backed suggestions only; it does not execute changes or mark a finding fixed.
- Verification endpoint distinguishes a user-reported fix from a passing technical check with a retained evidence reference and exact expected fixed version.
- Offline regression tests cover provider parsing, package identity, unsupported version schemes, matching evidence, remediation safety and verification gating.
- `evaluation/day3_quality_summary.json` summarizes the existing intent, NER and relation reports and highlights weak classes; no new model scores are fabricated.

## API endpoints

- `POST /api/v1/intelligence/lookup`
- `POST /api/v1/intelligence/assess`
- `POST /api/v1/remediation/assess`
- `POST /api/v1/verification/assess`

## Configuration

- `NVD_API_KEY` (optional; improves NVD request allowance)
- `GITHUB_TOKEN` (optional for public advisories; increases authenticated API allowance)
- `CYBERPULSE_INTEL_TIMEOUT_SECONDS` (optional, defaults to 8 seconds and is bounded by the client)

No credentials are embedded in source code. Provider errors are returned separately and never converted into `not_affected`.

## Required remaining platform integration

The Backend must pass the user's authenticated asset identity, exact installed component/version and the relevant finding/advisory context. The Backend must persist returned source records and technical evidence references. The platform owner remains responsible for scheduled provider synchronization, database persistence, UI workflows, alert generation and operational execution.

## Limitations

- This extension performs request-time lookups; it is not a scheduled monitoring worker or a persistent threat-intelligence database.
- OSV/GitHub exact package/version responses can support a source assertion. Unsupported package ecosystems and version schemes fail closed; NVD CPE criteria are preserved as evidence but not heuristically converted into product identities.
- CISA KEV indicates known exploitation, not whether a particular installed version is vulnerable.
- Remediation is advisory only. Verification is only as trustworthy as the technical check and evidence reference supplied by the platform; this service does not connect to or scan hosts.
- Existing model evaluation datasets remain small and partly template-based. See `evaluation/day3_quality_summary.json`.
