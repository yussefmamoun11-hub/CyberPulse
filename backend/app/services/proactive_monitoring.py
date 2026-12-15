from urllib.parse import unquote

from sqlalchemy.orm import Session, joinedload

from app.models.conversations_and_actions import Alert
from app.models.identity_and_assets import Asset, SoftwareVersion
from app.models.vulnerabilities_and_findings import Finding, Vulnerability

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


def cpes_match(
    installed_cpe: str | None,
    affected_cpes: list | None,
) -> bool:
    installed = canonical_cpe(installed_cpe)

    if installed is None or not isinstance(affected_cpes, list):
        return False

    if any(value in {"*", "-"} for value in installed[:4]):
        return False

    for affected_cpe in affected_cpes:
        affected = canonical_cpe(affected_cpe)

        if affected is None or affected[:3] != installed[:3]:
            continue

        if all(
            expected == "*" or expected == actual
            for expected, actual in zip(affected[3:], installed[3:])
        ):
            return True

    return False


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
        .order_by(Vulnerability.id.asc())
        .all()
    )

    stats = {
        "processed_records": 0,
        "findings_created": 0,
        "alerts_created": 0,
    }

    for software in software_versions:
        stats["processed_records"] += 1

        if canonical_cpe(software.cpe) is None:
            continue

        for vulnerability in vulnerabilities:
            if not cpes_match(software.cpe, vulnerability.affected_cpes):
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
                        "CPE product identity and specified attributes matched."
                    ),
                )
                db.add(finding)
                db.flush()
                stats["findings_created"] += 1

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
