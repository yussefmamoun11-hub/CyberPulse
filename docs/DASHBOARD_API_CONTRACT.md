# CyberPulse Dashboard Data API Contract

**Owner:** Backend/platform  
**Consumer:** Yussef Dashboard feature  
**Authentication:** JWT bearer token required for every endpoint.

All asset, technology, finding and alert data is scoped to the authenticated user. Threat-intelligence synchronization status describes the shared platform catalog because provider synchronization jobs are global in the current data model.

## Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/dashboard/overview` | KPI totals |
| GET | `/api/v1/dashboard/severity-distribution` | Finding counts grouped by vulnerability severity |
| GET | `/api/v1/dashboard/applicability-distribution` | Finding counts for the four applicability states |
| GET | `/api/v1/dashboard/asset-exposure` | Exposure aggregates per owned asset |
| GET | `/api/v1/dashboard/recent-findings` | Filterable recent findings |
| GET | `/api/v1/dashboard/recent-alerts` | Filterable recent alerts |
| GET | `/api/v1/dashboard/threat-intelligence-status` | Last job status for each provider |

## Overview semantics

Example response shape:

```json
{
  "total_assets": 12,
  "total_technologies": 18,
  "total_unique_vulnerabilities": 7,
  "total_findings": 9,
  "affected_findings": 4,
  "open_alerts": 2
}
```

- `total_assets`: assets owned by the current user.
- `total_technologies`: distinct technologies associated with the user's assets through software-version records.
- `total_unique_vulnerabilities`: distinct vulnerability records referenced by the user's findings.
- `total_findings`: findings attached to the user's assets.
- `affected_findings`: user findings whose applicability is exactly `affected`.
- `open_alerts`: unacknowledged alerts associated with the user's assets/findings.

The values above are illustrative only.

## Severity distribution

Returns all four severity keys in a stable order:

```json
[
  {"key": "critical", "count": 2},
  {"key": "high", "count": 3},
  {"key": "medium", "count": 1},
  {"key": "low", "count": 0}
]
```

**Counting rule:** counts are asset-specific Finding records grouped by their linked Vulnerability severity. One CVE affecting two assets contributes two findings, not one unique vulnerability.

## Applicability distribution

Returns all four canonical states and keeps them distinct:

- `affected`
- `not_affected`
- `unknown`
- `needs_review`

Example shape:

```json
[
  {"key": "affected", "count": 4},
  {"key": "not_affected", "count": 1},
  {"key": "unknown", "count": 2},
  {"key": "needs_review", "count": 2}
]
```

## Asset exposure

Returns one item per owned asset with:

- `asset_id`, `asset_name`, `asset_type`, `criticality`
- `affected_findings`: findings explicitly marked `affected`
- `critical_high_findings`: findings whose linked vulnerability severity is critical or high, independent of applicability
- `latest_finding_at`: latest Finding update timestamp, or null

No proprietary risk formula or synthetic trend is calculated.

## Recent findings

Optional query parameters:

| Parameter | Meaning |
|---|---|
| `severity` | critical, high, medium or low |
| `applicability` | affected, not_affected, unknown or needs_review |
| `asset_id` | Filter to one owned asset |
| `workflow_status` | Finding workflow status (open, confirmed, mitigated, false_positive) |
| `date_from` | Inclusive lower bound for Finding updated timestamp |
| `date_to` | Inclusive upper bound for Finding updated timestamp |
| `skip` | Offset; default 0 |
| `limit` | Page size; default 50, maximum 200 |

Each item returns finding ID, asset ID/name, product, version, CVE, title, severity, applicability, confidence, workflow status and update timestamp. Product/version are null if the Finding is not linked to a SoftwareVersion.

## Recent alerts

Optional query parameters:

- `severity`: info, low, medium, high or critical
- `acknowledged`: true or false
- `asset_id`: alert asset ID
- `skip`: offset; default 0
- `limit`: page size; default 50, maximum 200

Returns alert ID, asset/finding association, severity, title, message, acknowledgement state and creation timestamp.

## Threat-intelligence source health

Returns exactly four provider records:

- NVD
- CISA KEV
- OSV
- GitHub Security Advisories

Each record includes:

- `last_successful_sync`: end time of the latest job whose status is exactly `success`
- `last_attempt`: latest job's end time, start time or creation time
- `status`: latest recorded job status, or `not_synced`
- `records_processed`: count reported by the latest job
- `latest_error`: latest job error summary

A `partial_success` job is not reported as the last fully successful synchronization. Provider status is platform-global, not per-user, because the current BackgroundJob model has no user owner and providers populate a shared advisory catalog.

## Empty state and data limitations

- Empty collections return zero-count distribution values or empty lists, not fabricated example rows.
- No risk history or trend is inferred from current-state records.
- A global provider job status is not evidence that a specific user's asset is affected.
- The Dashboard UI must distinguish platform threat intelligence from asset-specific Finding applicability.
