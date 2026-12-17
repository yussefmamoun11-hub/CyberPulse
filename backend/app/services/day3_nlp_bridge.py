from __future__ import annotations

import json
import re
from typing import Any

import httpx
from sqlalchemy.orm import joinedload

from app.core.config import settings
from app.models.conversations_and_actions import RemediationRecord, VerificationRecord
from app.models.identity_and_assets import Asset, SoftwareVersion
from app.models.vulnerabilities_and_findings import Evidence, Finding, Vulnerability
from app.services.threat_intelligence.normalizer import normalize_references, normalize_severity, parse_date, parse_datetime
from app.services.threat_intelligence.repository import persist_advisories

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
REPORTED_FIX_RE = re.compile(
    r"\b(i|we)\s+(have\s+|already\s+)?(fixed|patched|upgraded|updated|resolved)\b",
    re.IGNORECASE,
)
SOURCE_NAMES = {
    "NVD": "NVD",
    "CISA_KEV": "CISA KEV",
    "OSV": "OSV",
    "GITHUB_ADVISORY": "GitHub Security Advisories",
}


def extract_cve_ids(text: str, active_cve_id: str | None = None) -> list[str]:
    values = [m.group(0).upper() for m in CVE_RE.finditer(text or "")]
    if active_cve_id and CVE_RE.fullmatch(active_cve_id.strip()):
        values.append(active_cve_id.strip().upper())
    return list(dict.fromkeys(values))[:3]


def ecosystem_hint(product_name: str, category: str | None = None) -> str | None:
    """Infer only unambiguous package ecosystems; never treat broad asset categories as ecosystems."""
    name = (product_name or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+", name):
        return "Maven"
    if name.lower().startswith("npm:"):
        return "npm"
    if name.lower().startswith("pypi:"):
        return "PyPI"
    return None


def _post_nlp(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    base = (settings.NLP_SERVICE_URL or "").strip().rstrip("/")
    if not base:
        raise RuntimeError("NLP_SERVICE_URL is not configured")
    timeout = max(45.0, min(float(settings.NLP_SERVICE_TIMEOUT_SECONDS) * 3.0, 120.0))
    response = httpx.post(f"{base}{path}", json=payload, timeout=timeout)
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict):
        raise ValueError("NLP Day 3 endpoint returned a non-object response")
    return result


def _cve_for_record(record: dict[str, Any], requested_cve: str) -> str | None:
    candidates = [record.get("identifier"), *(record.get("aliases") or [])]
    for value in candidates:
        if isinstance(value, str) and CVE_RE.fullmatch(value.strip()):
            return value.strip().upper()
    # The NLP provider workflow has already queried this exact CVE and filtered records.
    return requested_cve


def _advisory_payload(record: dict[str, Any], requested_cve: str) -> dict[str, Any] | None:
    source = str(record.get("source") or "")
    source_name = SOURCE_NAMES.get(source)
    native_id = str(record.get("identifier") or "").strip()
    aliases = [x for x in (record.get("aliases") or []) if isinstance(x, str)]
    # GitHub can return multiple advisories for one CVE; persist each by its GHSA ID.
    if source == "GITHUB_ADVISORY":
        native_id = next((x for x in aliases if x.upper().startswith("GHSA-")), native_id)
    if not source_name or not native_id:
        return None
    details = record.get("details") if isinstance(record.get("details"), dict) else {}
    references: list[Any] = [record.get("url")]
    references.extend(details.get("reference_urls") or [])
    references.extend(details.get("references") or [])
    references = normalize_references(references)
    package_ranges = details.get("affected_ranges") or details.get("packages") or []
    affected_cpes = [
        item.get("criteria") for item in (details.get("cpe_match_criteria") or [])
        if isinstance(item, dict) and item.get("criteria")
    ]
    return {
        "source_name": source_name,
        "native_id": native_id,
        "cve_id": _cve_for_record(record, requested_cve),
        "title": str(record.get("title") or native_id)[:500],
        "summary": str(record.get("summary") or record.get("title") or native_id),
        "severity": normalize_severity(record.get("severity")) or "unknown",
        "cvss_score": details.get("cvss_score"),
        "cvss_vector": details.get("cvss_vector"),
        "package_ecosystem": record.get("ecosystem"),
        "package_name": record.get("package_name"),
        "affected_ranges": package_ranges if isinstance(package_ranges, list) else [],
        "affected_cpes": affected_cpes,
        "aliases": list(dict.fromkeys(aliases)),
        "references": references,
        "provider_data": record,
        "known_exploited": record.get("exploited_in_wild"),
        "date_added": parse_date(details.get("date_added")),
        "due_date": parse_date(details.get("due_date")),
        "published_at": parse_datetime(record.get("published_at")),
        "modified_at": parse_datetime(record.get("updated_at")),
    }


def _save_provider_records(db, records: list[dict[str, Any]], cve_id: str) -> int:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        normalized = _advisory_payload(record, cve_id)
        if normalized:
            grouped.setdefault(normalized.pop("source_name"), []).append(normalized)
    saved = 0
    for source_name, advisories in grouped.items():
        result = persist_advisories(db, source_name, advisories)
        saved += int(result.get("total", 0))
    return saved


def _ensure_evidence(db, finding: Finding, evidence_type: str, source_tool: str, payload: dict[str, Any]) -> bool:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    exists = db.query(Evidence.id).filter(
        Evidence.finding_id == finding.id,
        Evidence.evidence_type == evidence_type,
        Evidence.raw_data == raw,
    ).first()
    if exists:
        return False
    db.add(Evidence(
        finding_id=finding.id,
        evidence_type=evidence_type,
        source_tool=source_tool,
        raw_data=raw,
        structured_data=payload,
    ))
    db.flush()
    return True


def _persist_match(db, asset: Asset, software: SoftwareVersion, cve_id: str,
                   match: dict[str, Any], records: list[dict[str, Any]]) -> tuple[Finding | None, int]:
    vulnerability = db.query(Vulnerability).filter(Vulnerability.cve_id == cve_id).first()
    if vulnerability is None:
        return None, 0
    status = str(match.get("status") or "unknown")
    if status not in {"affected", "not_affected", "unknown", "needs_review"}:
        status = "needs_review"
    finding = db.query(Finding).filter(
        Finding.asset_id == asset.id,
        Finding.vulnerability_id == vulnerability.id,
        Finding.software_version_id == software.id,
    ).first()
    if finding is None:
        finding = Finding(
            asset_id=asset.id,
            vulnerability_id=vulnerability.id,
            software_version_id=software.id,
            status="false_positive" if status == "not_affected" else "open",
            applicability_status=status,
            confidence_score=float(match.get("confidence") or 0.0),
            applicability_reason=str(match.get("explanation") or "Evidence-backed NLP applicability assessment."),
        )
        db.add(finding)
        db.flush()
    else:
        finding.applicability_status = status
        finding.confidence_score = float(match.get("confidence") or 0.0)
        finding.applicability_reason = str(match.get("explanation") or "Evidence-backed NLP applicability assessment.")
        if status == "not_affected":
            finding.status = "false_positive"
        elif finding.status == "false_positive":
            finding.status = "open"
        db.flush()

    evidence_count = 0
    for record in records:
        evidence_count += int(_ensure_evidence(
            db, finding, "threat_intelligence_provider", str(record.get("source") or "NLP Intelligence"),
            {"provider_record": record, "cve_id": cve_id, "asset_id": asset.id, "software_version_id": software.id},
        ))
    evidence_count += int(_ensure_evidence(
        db, finding, "applicability_assessment", "CyberPulse NLP Intelligence",
        {"match": match, "asset_id": asset.id, "software_version_id": software.id, "cve_id": cve_id},
    ))

    db.flush()
    return finding, evidence_count


def _assess_remediation(db, finding: Finding, component: dict[str, Any], cve_id: str,
                        evidence: list[dict[str, Any]], asset_id: int) -> list[int]:
    response = _post_nlp("/api/v1/remediation/assess", {
        "match_status": finding.applicability_status,
        "component": component,
        "vulnerability_id": cve_id,
        "asset_id": str(asset_id),
        "finding_id": str(finding.id),
        "evidence": evidence,
    })
    created: list[int] = []
    for recommendation in response.get("recommendations", []):
        action = str(recommendation.get("action") or "Review vendor advisory")
        summary = action[:500]
        existing = db.query(RemediationRecord).filter(
            RemediationRecord.finding_id == finding.id,
            RemediationRecord.action_source == "recommended",
            RemediationRecord.summary == summary,
        ).first()
        if existing:
            created.append(existing.id)
            _ensure_evidence(db, finding, "remediation_recommendation", "CyberPulse NLP Intelligence", recommendation)
            continue
        action_type = "upgrade" if re.search(r"upgrade|update|fixed version", action, re.I) else "patch"
        row = RemediationRecord(
            finding_id=finding.id,
            action_type=action_type,
            action_source="recommended",
            summary=summary,
            # This is a recommendation, not an executed remediation. The rationale
            # remains in the remediation_recommendation Evidence record below.
            steps_taken=None,
            status="planned",
            performed_by=None,
        )
        db.add(row)
        db.flush()
        _ensure_evidence(db, finding, "remediation_recommendation", "CyberPulse NLP Intelligence", recommendation)
        created.append(row.id)
    return created


def _verification_outcome(
    nlp_status: str,
    *,
    technical_check_passed: bool,
    technical_evidence_reference: str | None,
    observed_version: str | None,
    expected_fixed_version: str | None,
) -> str:
    """Require explicit technical evidence before resolving a Finding."""
    evidence_present = bool(
        technical_check_passed
        and technical_evidence_reference
        and observed_version
        and expected_fixed_version
    )
    if not evidence_present:
        return "NEEDS_REVIEW"
    return {
        "verified": "VERIFIED_FIXED",
        "not_verified": "STILL_AFFECTED",
        "needs_review": "NEEDS_REVIEW",
    }.get(str(nlp_status or "needs_review").lower(), "NEEDS_REVIEW")


def _load_software_versions(db, asset_id: int, selected_software_version_id: int | None = None) -> list[SoftwareVersion]:
    """Load every registered software version; do not silently cap an asset at eight rows."""
    query = db.query(SoftwareVersion).options(joinedload(SoftwareVersion.technology)).filter(
        SoftwareVersion.asset_id == asset_id
    )
    if selected_software_version_id is not None:
        query = query.filter(SoftwareVersion.id == selected_software_version_id)
    return query.order_by(SoftwareVersion.id.asc()).all()


def _latest_completed_remediation(db, finding_id: int) -> RemediationRecord | None:
    """Return only a remediation confirmed completed, never a planned recommendation."""
    return (
        db.query(RemediationRecord)
        .filter(
            RemediationRecord.finding_id == finding_id,
            RemediationRecord.status == "completed",
            RemediationRecord.completed_at.isnot(None),
        )
        .order_by(RemediationRecord.completed_at.desc(), RemediationRecord.id.desc())
        .first()
    )


def _assess_verification(db, finding: Finding, text: str, asset_id: int) -> dict[str, Any]:
    reported = bool(REPORTED_FIX_RE.search(text or ""))

    # DAY3_VERIFICATION_EVIDENCE_GUARD: this chat flow has no trusted scanner/version evidence source yet.
    # Keep these values explicit so an NLP-only "verified" response can never
    # resolve a Finding accidentally.
    technical_check_passed = False
    technical_evidence_reference = None
    observed_version = None
    expected_fixed_version = None

    response = _post_nlp("/api/v1/verification/assess", {
        "asset_id": str(asset_id),
        "finding_id": str(finding.id),
        "remediation_reported_by_user": reported,
        "technical_check_passed": technical_check_passed,
        "technical_evidence_reference": technical_evidence_reference,
        "observed_version": observed_version,
        "expected_fixed_version": expected_fixed_version,
    })

    nlp_reported_status = str(response.get("status") or "needs_review")
    outcome = _verification_outcome(
        nlp_reported_status,
        technical_check_passed=technical_check_passed,
        technical_evidence_reference=technical_evidence_reference,
        observed_version=observed_version,
        expected_fixed_version=expected_fixed_version,
    )
    final_status = {
        "VERIFIED_FIXED": "verified",
        "STILL_AFFECTED": "not_verified",
        "NEEDS_REVIEW": "needs_review",
    }[outcome]
    response = {
        **response,
        "nlp_reported_status": nlp_reported_status,
        "status": final_status,
        "technical_evidence_present": False,
    }

    _ensure_evidence(db, finding, "verification_assessment", "CyberPulse NLP Intelligence", response)
    remediation = _latest_completed_remediation(db, finding.id)
    row = VerificationRecord(
        finding_id=finding.id,
        remediation_id=remediation.id if remediation else None,
        verification_method="manual_review",
        outcome=outcome,
        is_resolved=(outcome == "VERIFIED_FIXED"),
        notes=str(response.get("explanation") or "Technical verification evidence is required."),
        verified_by="CyberPulse NLP Intelligence",
    )
    db.add(row)
    db.flush()
    return {"verification_id": row.id, **response}
def run_day3_nlp_workflow(db, *, user_id: int, asset_id: int | None,
                          active_finding_id: int | None, active_cve_id: str | None,
                          text: str, intent: str | None) -> dict[str, Any]:
    """Run the request-time NLP intelligence assessment against a user-owned asset and persist it."""
    selected_software_version_id = None
    if not asset_id and active_finding_id:
        owned_finding = db.query(Finding).join(Asset).filter(
            Finding.id == active_finding_id, Asset.owner_id == user_id
        ).first()
        if owned_finding:
            asset_id = owned_finding.asset_id
            active_cve_id = owned_finding.vulnerability.cve_id
            selected_software_version_id = owned_finding.software_version_id
    if not asset_id:
        return {"status": "asset_not_selected", "summary": "Select an asset to run an asset-aware assessment."}

    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.owner_id == user_id).first()
    if asset is None:
        raise ValueError("Selected asset does not belong to the authenticated user")

    if active_finding_id:
        owned_finding = db.query(Finding).join(Asset).filter(
            Finding.id == active_finding_id, Asset.owner_id == user_id, Finding.asset_id == asset.id
        ).first()
        if owned_finding is None:
            raise ValueError("Selected finding does not belong to the selected asset")
        active_cve_id = active_cve_id or owned_finding.vulnerability.cve_id
        selected_software_version_id = owned_finding.software_version_id

    if intent not in {
        "VULNERABILITY_LOOKUP", "VERSION_ANALYSIS", "THREAT_INTELLIGENCE_QUERY",
        "RISK_ASSESSMENT", "REMEDIATION_REQUEST", "VERIFICATION_REQUEST",
        "MONITORING_ALERT_QUERY",
    }:
        return {"status": "context_only", "asset_id": asset.id}

    cve_ids = extract_cve_ids(text, active_cve_id)
    if not cve_ids:
        return {"status": "asset_context_saved", "asset_id": asset.id, "summary": f"Investigation context is linked to asset {asset.name}. Include a CVE ID to run evidence-backed vulnerability assessment."}

    versions = _load_software_versions(db, asset.id, selected_software_version_id)
    if not versions:
        return {"status": "no_registered_software", "asset_id": asset.id, "cve_ids": cve_ids,
                "summary": f"Asset {asset.name} has no registered software versions. Add exact software/version inventory before assessment."}

    workflow_findings: list[dict[str, Any]] = []
    total_evidence = 0
    total_advisories = 0
    provider_errors: list[str] = []
    remediation_ids: list[int] = []
    verification_results: list[dict[str, Any]] = []

    for cve_id in cve_ids:
        for software in versions:
            technology = software.technology
            component = {
                "product_name": technology.name,
                "vendor": technology.vendor,
                "version": software.version,
                "ecosystem": ecosystem_hint(technology.name, technology.category),
                "product_identifier": software.cpe,
            }
            assessment = _post_nlp("/api/v1/intelligence/assess", {
                "component": component,
                "vulnerability_ids": [cve_id],
                "asset_id": str(asset.id),
                "finding_id": str(active_finding_id) if active_finding_id else None,
            })
            lookup = assessment.get("lookup") or {}
            records = lookup.get("records") or []
            provider_errors.extend(str(x) for x in (lookup.get("provider_errors") or []))
            total_advisories += _save_provider_records(db, records, cve_id)

            for match in assessment.get("matches") or []:
                match_component = match.get("component") or {}
                if str(match_component.get("product_name", "")).casefold() != technology.name.casefold():
                    continue
                if str(match_component.get("version", "")).casefold() != software.version.casefold():
                    continue
                finding, evidence_count = _persist_match(
                    db, asset, software, cve_id, match, records
                )
                total_evidence += evidence_count
                if finding is None:
                    continue
                item: dict[str, Any] = {
                    "finding_id": finding.id,
                    "asset_id": asset.id,
                    "software_version_id": software.id,
                    "product": technology.name,
                    "version": software.version,
                    "cve_id": cve_id,
                    "applicability_status": finding.applicability_status,
                    "evidence_count": evidence_count,
                    "source_records": len(records),
                }
                if intent == "REMEDIATION_REQUEST" and finding.applicability_status == "affected":
                    item["remediation_ids"] = _assess_remediation(
                        db, finding, component, cve_id, records, asset.id
                    )
                    remediation_ids.extend(item["remediation_ids"])
                if intent == "VERIFICATION_REQUEST":
                    verification = _assess_verification(db, finding, text, asset.id)
                    item["verification"] = verification
                    verification_results.append(verification)
                workflow_findings.append(item)

    db.commit()
    summaries = [
        f"{x['product']} {x['version']} on {asset.name}: {x['cve_id']} = {x['applicability_status']} (Finding #{x['finding_id']})."
        for x in workflow_findings
    ]
    if remediation_ids:
        summaries.append(f"Saved {len(remediation_ids)} remediation recommendation record(s); no remediation was executed.")
    if verification_results:
        summaries.append("Verification was recorded as review-required unless a separate technical check and retained evidence are supplied.")
    if not summaries:
        summaries.append(f"Threat-intelligence records were checked for {asset.name}, but no persisted asset/version match was produced. Review provider errors and registered package identity.")
    return {
        "status": "assessed" if workflow_findings else "providers_checked_no_persisted_match",
        "asset_id": asset.id,
        "asset_name": asset.name,
        "cve_ids": cve_ids,
        "findings": workflow_findings,
        "evidence_created": total_evidence,
        "advisories_upserted": total_advisories,
        "remediation_ids": remediation_ids,
        "verification_results": verification_results,
        "provider_errors": provider_errors,
        "summary": "\n".join(summaries),
    }
