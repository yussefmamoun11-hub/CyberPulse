import json
from urllib.parse import unquote

from sqlalchemy.orm import Session, joinedload

from app.models.conversations_and_actions import Alert
from app.models.identity_and_assets import Asset, SoftwareVersion
from app.models.vulnerabilities_and_findings import (
    Evidence,
    Finding,
    Vulnerability,
)

ALERT_SEVERITIES = {"high", "critical"}
PROACTIVE_ALERT_PREFIX = "Proactive monitoring:"


def canonical_cpe(value: str | None) -> tuple[str, ...] | None:
    if not isinstance(value, str):
        return None

    value = value.strip()
    if not value or "\\" in value:
        return None

    if value.startswith("cpe:2.3:"):
        parts = value[len("cpe:2.3:"):].split(":")
        if len(parts) != 11:
            return None
    elif value.startswith("cpe:/"):
        parts = [
            unquote(part)
            for part in value[len("cpe:/"):].split(":")
        ]
        if not 3 <= len(parts) <= 7:
            return None
    else:
        return None

    normalized = tuple(part.casefold() for part in parts)

    if any(not part for part in normalized):
        return None

    return normalized + ("*",) * (11 - len(normalized))



CPE_ATTRIBUTES = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)


def describe_cpe_match(affected_cpe: str) -> dict:
    """Describe wildcard scope without changing the matching decision."""
    canonical = canonical_cpe(affected_cpe)
    if canonical is None:
        raise ValueError("Invalid affected CPE.")

    if affected_cpe.startswith("cpe:2.3:"):
        raw_parts = affected_cpe[len("cpe:2.3:"):].split(":")
        implicit_wildcards = []
    elif affected_cpe.startswith("cpe:/"):
        raw_parts = [
            unquote(part)
            for part in affected_cpe[len("cpe:/"):].split(":")
        ]
        implicit_wildcards = list(
            CPE_ATTRIBUTES[len(raw_parts):]
        )
    else:
        raise ValueError("Unsupported CPE format.")

    explicit_wildcards = [
        CPE_ATTRIBUTES[index]
        for index, value in enumerate(raw_parts)
        if value == "*"
    ]

    wildcard_attributes = [
        CPE_ATTRIBUTES[index]
        for index, value in enumerate(canonical)
        if value == "*"
    ]

    return {
        "match_specificity": (
            "wildcard" if wildcard_attributes else "exact"
        ),
        "wildcard_attributes": wildcard_attributes,
        "explicit_wildcard_attributes": explicit_wildcards,
        "implicit_wildcard_attributes": implicit_wildcards,
    }


def matching_affected_cpe(
    installed_cpe: str | None,
    affected_cpes: list | None,
) -> str | None:
    installed = canonical_cpe(installed_cpe)

    if installed is None or not isinstance(affected_cpes, list):
        return None

    if any(value in {"*", "-"} for value in installed[:4]):
        return None

    for affected_cpe in affected_cpes:
        if not isinstance(affected_cpe, str):
            continue

        affected = canonical_cpe(affected_cpe)

        if affected is None or affected[:3] != installed[:3]:
            continue

        if all(
            expected == "*" or expected == actual
            for expected, actual in zip(affected[3:], installed[3:])
        ):
            return affected_cpe

    return None


def cpes_match(
    installed_cpe: str | None,
    affected_cpes: list | None,
) -> bool:
    return matching_affected_cpe(installed_cpe, affected_cpes) is not None


def build_cpe_evidence(software, vulnerability, affected_cpe):
    source = vulnerability.source

    match_metadata = describe_cpe_match(affected_cpe)

    structured_data = {
        "match_method": "CPE 2.3 / CPE 2.2 attribute comparison",
        "match_result": "deterministic_rule_match",
        **match_metadata,
        "software_version_id": software.id,
        "asset_id": software.asset_id,
        "technology_id": software.technology_id,
        "technology_name": software.technology.name,
        "installed_version": software.version,
        "installed_cpe": software.cpe,
        "matched_affected_cpe": affected_cpe,
        "vulnerability_id": vulnerability.id,
        "cve_id": vulnerability.cve_id,
        "threat_intelligence_source": (
            {
                "source_id": source.id,
                "name": source.name,
                "source_type": source.source_type,
                "base_url": source.base_url,
            }
            if source is not None
            else None
        ),
        "published_at": (
            vulnerability.published_at.isoformat()
            if vulnerability.published_at is not None
            else None
        ),
        "references": vulnerability.references or [],
        "assessment_scope": (
            "Inventory CPE matched threat-intelligence affected CPE. "
            "This is not evidence of an external host scan or exploitation."
        ),
        "confidence_semantics": (
            "The existing finding confidence_score is not a calibrated "
            "probability and must not be interpreted as exploit likelihood. "
            "This evidence records a deterministic CPE rule match only."
        ),
    }

    raw_data = json.dumps(
        structured_data,
        ensure_ascii=False,
        sort_keys=True,
    )

    return raw_data, structured_data


def ensure_cpe_evidence(db, finding, software, vulnerability, affected_cpe):
    raw_data, structured_data = build_cpe_evidence(
        software,
        vulnerability,
        affected_cpe,
    )

    existing = (
        db.query(Evidence.id)
        .filter(
            Evidence.finding_id == finding.id,
            Evidence.evidence_type == "cpe_match",
            Evidence.raw_data == raw_data,
        )
        .first()
    )

    if existing is not None:
        return False

    db.add(
        Evidence(
            finding_id=finding.id,
            evidence_type="cpe_match",
            source_tool="CyberPulse CPE Matcher",
            raw_data=raw_data,
            structured_data=structured_data,
        )
    )
    db.flush()
    return True


def scan_assets(db: Session) -> dict[str, int]:
    software_versions = (
        db.query(SoftwareVersion)
        .join(Asset, SoftwareVersion.asset_id == Asset.id)
        .options(
            joinedload(SoftwareVersion.asset),
            joinedload(SoftwareVersion.technology),
        )
        .filter(Asset.owner_id.isnot(None))
        .order_by(SoftwareVersion.id.asc())
        .all()
    )

    vulnerabilities = (
        db.query(Vulnerability)
        .options(joinedload(Vulnerability.source))
        .order_by(Vulnerability.id.asc())
        .all()
    )

    stats = {
        "processed_records": 0,
        "findings_created": 0,
        "evidence_created": 0,
        "alerts_created": 0,
    }

    for software in software_versions:
        stats["processed_records"] += 1

        if canonical_cpe(software.cpe) is None:
            continue

        for vulnerability in vulnerabilities:
            affected_cpe = matching_affected_cpe(
                software.cpe,
                vulnerability.affected_cpes,
            )
            if affected_cpe is None:
                continue

            finding = (
                db.query(Finding)
                .filter(
                    Finding.asset_id == software.asset_id,
                    Finding.vulnerability_id == vulnerability.id,
                    Finding.software_version_id == software.id,
                )
                .first()
            )

            if finding is None:
                finding = Finding(
                    asset_id=software.asset_id,
                    vulnerability_id=vulnerability.id,
                    software_version_id=software.id,
                    status="open",
                    applicability_status="affected",
                    confidence_score=1.0,
                    applicability_reason=(
                        "Recorded inventory CPE matched the vulnerability "
                        "affected CPE. This does not represent an external "
                        "host scan or proof of exploitation."
                    ),
                )
                db.add(finding)
                db.flush()
                stats["findings_created"] += 1

            if ensure_cpe_evidence(
                db,
                finding,
                software,
                vulnerability,
                affected_cpe,
            ):
                stats["evidence_created"] += 1

            if (vulnerability.severity or "").casefold() not in ALERT_SEVERITIES:
                continue

            proactive_title = (
                f"{PROACTIVE_ALERT_PREFIX} {vulnerability.cve_id}"
            )

            existing_alert = (
                db.query(Alert.id)
                .filter(
                    Alert.finding_id == finding.id,
                    Alert.title == proactive_title,
                )
                .first()
            )

            if existing_alert is not None:
                continue

            db.add(
                Alert(
                    asset_id=software.asset_id,
                    finding_id=finding.id,
                    severity=vulnerability.severity.casefold(),
                    title=proactive_title,
                    message=(
                        f"{vulnerability.cve_id} matches "
                        f"{software.technology.name} {software.version} "
                        f"on asset {software.asset.name}."
                    ),
                    is_acknowledged=False,
                )
            )
            stats["alerts_created"] += 1

    db.commit()
    return stats
