"""Conservative, idempotent package/CPE advisory correlation."""
import json
import re
from packaging.specifiers import SpecifierSet
from packaging.version import Version, InvalidVersion
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session, joinedload

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.conversations_and_actions import Alert
from app.models.vulnerabilities_and_findings import Evidence, Finding, ProviderAdvisory, Vulnerability

router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["Threat Intelligence Correlation"])


def _version(value):
    try:
        return Version(str(value).strip().lstrip("v"))
    except (InvalidVersion, ValueError, TypeError):
        return None


def _range_contains(version_text, advisory):
    version = _version(version_text)
    if version is None:
        return False
    ranges = advisory.affected_ranges or []
    for entry in ranges:
        if not isinstance(entry, dict):
            continue
        explicit = entry.get("versions")
        if isinstance(explicit, list) and version_text in [str(x) for x in explicit]:
            return True
        vulnerable_range = entry.get("vulnerable_version_range")
        if isinstance(vulnerable_range, str) and vulnerable_range.strip():
            try:
                if version in SpecifierSet(vulnerable_range):
                    return True
            except Exception:
                pass
        events = []
        for rng in entry.get("ranges", []) if isinstance(entry.get("ranges"), list) else []:
            if isinstance(rng, dict):
                events.extend(rng.get("events", []) if isinstance(rng.get("events"), list) else [])
        # OSV event ranges: introduced -> fixed/last_affected/limit.
        introduced = None
        for event in events:
            if not isinstance(event, dict):
                continue
            if "introduced" in event:
                introduced = _version(event["introduced"])
            for ending in ("fixed", "last_affected", "limit"):
                if ending not in event:
                    continue
                bound = _version(event[ending])
                if bound is None:
                    continue
                lower_ok = introduced is None or version >= introduced
                upper_ok = version < bound if ending in ("fixed", "limit") else version <= bound
                if lower_ok and upper_ok:
                    return True
                introduced = None
        # A package/version match without a recognized affected range is not
        # treated as a vulnerability; this deliberately avoids false positives.
    return False


def _flatten_cpe_matches(value):
    if isinstance(value, dict):
        for match in value.get("cpeMatch", []) if isinstance(value.get("cpeMatch"), list) else []:
            if isinstance(match, dict) and match.get("vulnerable", True):
                yield match
        for child in value.values():
            yield from _flatten_cpe_matches(child)
    elif isinstance(value, list):
        for child in value:
            yield from _flatten_cpe_matches(child)


def _cpe_match(installed, match):
    if not installed or not isinstance(match, dict):
        return False
    criteria = match.get("criteria") or match.get("cpe23Uri")
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return False
    installed_parts = installed.split(":")
    criteria_parts = criteria.split(":")
    if len(installed_parts) < 6 or len(criteria_parts) < 6:
        return False
    # Match part/vendor/product; wildcard criteria are accepted.
    for index in (2, 3, 4):
        wanted = criteria_parts[index]
        actual = installed_parts[index]
        if wanted not in ("*", "-") and wanted.lower() != actual.lower():
            return False
    installed_version = installed_parts[5]
    criteria_version = criteria_parts[5]
    if criteria_version not in ("*", "-") and criteria_version != installed_version:
        return False
    version = _version(installed_version)
    if version is None:
        return criteria_version == installed_version
    start_in = _version(match.get("versionStartIncluding"))
    start_ex = _version(match.get("versionStartExcluding"))
    end_in = _version(match.get("versionEndIncluding"))
    end_ex = _version(match.get("versionEndExcluding"))
    if start_in is not None and version < start_in: return False
    if start_ex is not None and version <= start_ex: return False
    if end_in is not None and version > end_in: return False
    if end_ex is not None and version >= end_ex: return False
    return True


@router.post("/correlate")
def correlate_inventory(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    versions = db.query(SoftwareVersion).join(Asset).options(
        joinedload(SoftwareVersion.asset), joinedload(SoftwareVersion.technology)
    ).filter(Asset.owner_id == current_user.id).all()
    advisories = db.query(ProviderAdvisory).options(
        joinedload(ProviderAdvisory.source), joinedload(ProviderAdvisory.vulnerability)
    ).all()
    package_index = {}
    cpe_advisories = []
    for advisory in advisories:
        if advisory.package_name:
            package_index.setdefault(advisory.package_name.strip().lower(), []).append(advisory)
        if advisory.source and advisory.source.name == "NVD" and advisory.affected_ranges:
            cpe_advisories.append(advisory)

    created_findings = 0
    created_alerts = 0
    already_present = 0
    reviewed = 0
    scanned_versions = 0
    for software in versions:
        technology = software.technology
        asset = software.asset
        if technology is None or asset is None:
            continue
        scanned_versions += 1
        candidates = list(package_index.get(technology.name.strip().lower(), []))
        installed_cpe = software.cpe or technology.cpe_prefix
        cpe_hits = []
        if installed_cpe:
            for advisory in cpe_advisories:
                if any(_cpe_match(installed_cpe, item) for item in _flatten_cpe_matches(advisory.affected_ranges)):
                    cpe_hits.append(advisory)
        candidates.extend(cpe_hits)
        seen = set()
        for advisory in candidates:
            if advisory.id in seen:
                continue
            seen.add(advisory.id)
            if not advisory.vulnerability_id:
                continue
            vuln = advisory.vulnerability
            if vuln is None:
                vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == (advisory.cve_id or "")).first()
            if vuln is None:
                continue
            category = (technology.category or "").strip().lower()
            ecosystem = (advisory.package_ecosystem or "").strip().lower()
            if category == "python-package":
                ecosystem_match = ecosystem in {"pypi", "python", "pip"}
            elif category == "npm-package":
                ecosystem_match = ecosystem in {"npm", "npmjs"}
            else:
                ecosystem_match = False
            package_match = bool(
                ecosystem_match
                and advisory.package_name
                and advisory.package_name.strip().lower() == technology.name.strip().lower()
                and _range_contains(software.version, advisory)
            )
            cpe_match = advisory in cpe_hits
            if not (package_match or cpe_match):
                continue
            existing = db.query(Finding).filter(
                Finding.asset_id == asset.id,
                Finding.vulnerability_id == vuln.id,
                Finding.software_version_id == software.id,
            ).first()
            if existing:
                already_present += 1
                continue
            evidence = {
                "provider": advisory.source.name if advisory.source else "Threat Intelligence",
                "advisory_id": advisory.native_id,
                "cve_id": vuln.cve_id,
                "package_name": advisory.package_name,
                "package_ecosystem": advisory.package_ecosystem,
                "installed_version": software.version,
                "match_type": "package_range" if package_match else "cpe_range",
                "affected_ranges": advisory.affected_ranges or [],
                "known_exploited": advisory.known_exploited,
            }
            finding = Finding(
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                software_version_id=software.id,
                status="open",
                applicability_status="affected",
                confidence_score=0.98 if package_match else 0.95,
                applicability_reason=(
                    f"Installed {technology.name} {software.version} matched a vulnerable "
                    f"range from {evidence['provider']} ({advisory.native_id})."
                ),
            )
            db.add(finding)
            db.flush()
            db.add(Evidence(
                finding_id=finding.id,
                evidence_type="threat_intelligence_version_match",
                source_tool="CyberPulse Threat Intelligence Correlation",
                raw_data=json.dumps(evidence, ensure_ascii=False, default=str),
                structured_data=evidence,
            ))
            created_findings += 1
            severity = (vuln.severity or "").lower()
            if severity in {"high", "critical"}:
                db.add(Alert(
                    asset_id=asset.id,
                    finding_id=finding.id,
                    severity=severity,
                    title=f"{severity.upper()} vulnerability affects {asset.name}",
                    message=f"{vuln.cve_id} matches installed {technology.name} {software.version}. Source: {evidence['provider']} / {advisory.native_id}.",
                    is_acknowledged=False,
                ))
                created_alerts += 1
    db.commit()
    return {
        "assets_in_scope": db.query(Asset).filter(Asset.owner_id == current_user.id).count(),
        "software_versions_scanned": scanned_versions,
        "provider_advisories_considered": len(advisories),
        "new_findings": created_findings,
        "new_high_critical_alerts": created_alerts,
        "existing_findings_skipped": already_present,
        "review_queue": reviewed,
        "matching_policy": "Exact package identity plus vulnerable range, or installed CPE plus NVD version range. No uncertain matches are promoted to findings.",
    }
