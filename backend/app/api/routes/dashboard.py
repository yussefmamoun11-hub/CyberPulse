"""User-scoped dashboard APIs backed by persisted CyberPulse data."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Session, aliased

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.conversations_and_actions import Alert
from app.models.identity_and_assets import Asset, SoftwareVersion, Technology, User
from app.models.vulnerabilities_and_findings import (
    BackgroundJob,
    Finding,
    ThreatIntelligenceSource,
    Vulnerability,
)
from app.schemas.dashboard import (
    AssetExposureItem,
    DashboardOverview,
    DistributionItem,
    RecentAlertItem,
    RecentFindingItem,
    ThreatIntelligenceStatusItem,
)

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])

SEVERITIES = ("critical", "high", "medium", "low")
APPLICABILITY_STATES = (
    "affected",
    "not_affected",
    "unknown",
    "needs_review",
)
PROVIDERS = (
    "NVD",
    "CISA KEV",
    "OSV",
    "GitHub Security Advisories",
)


def _owned_findings_query(db: Session, user: User):
    return (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.owner_id == user.id)
    )


def _owned_alerts_query(db: Session, user: User):
    alert_asset = aliased(Asset)
    finding_asset = aliased(Asset)
    return (
        db.query(Alert, alert_asset.name.label("asset_name"))
        .outerjoin(alert_asset, Alert.asset_id == alert_asset.id)
        .outerjoin(Finding, Alert.finding_id == Finding.id)
        .outerjoin(finding_asset, Finding.asset_id == finding_asset.id)
        .filter(
            or_(
                and_(
                    Alert.asset_id.isnot(None),
                    alert_asset.owner_id == user.id,
                ),
                and_(
                    Alert.finding_id.isnot(None),
                    finding_asset.owner_id == user.id,
                ),
            )
        )
    )


@router.get("/overview", response_model=DashboardOverview)
def dashboard_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    assets_count = db.query(func.count(Asset.id)).filter(
        Asset.owner_id == current_user.id
    ).scalar() or 0

    technologies_count = (
        db.query(func.count(func.distinct(SoftwareVersion.technology_id)))
        .join(Asset, SoftwareVersion.asset_id == Asset.id)
        .filter(Asset.owner_id == current_user.id)
        .scalar()
        or 0
    )

    findings_query = _owned_findings_query(db, current_user)
    findings_count = findings_query.with_entities(
        func.count(Finding.id)
    ).scalar() or 0
    unique_vulnerabilities = findings_query.with_entities(
        func.count(func.distinct(Finding.vulnerability_id))
    ).scalar() or 0
    affected_findings = findings_query.filter(
        Finding.applicability_status == "affected"
    ).with_entities(func.count(Finding.id)).scalar() or 0

    open_alerts = _owned_alerts_query(db, current_user).filter(
        Alert.is_acknowledged.is_(False)
    ).with_entities(func.count(Alert.id)).scalar() or 0

    return DashboardOverview(
        total_assets=assets_count,
        total_technologies=technologies_count,
        total_unique_vulnerabilities=unique_vulnerabilities,
        total_findings=findings_count,
        affected_findings=affected_findings,
        open_alerts=open_alerts,
    )


@router.get(
    "/severity-distribution",
    response_model=list[DistributionItem],
)
def severity_distribution(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        _owned_findings_query(db, current_user)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .with_entities(
            func.lower(Vulnerability.severity),
            func.count(Finding.id),
        )
        .group_by(func.lower(Vulnerability.severity))
        .all()
    )
    counts = {severity: 0 for severity in SEVERITIES}
    for severity, count in rows:
        if severity in counts:
            counts[severity] = int(count)

    return [
        DistributionItem(key=severity, count=counts[severity])
        for severity in SEVERITIES
    ]


@router.get(
    "/applicability-distribution",
    response_model=list[DistributionItem],
)
def applicability_distribution(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        _owned_findings_query(db, current_user)
        .with_entities(
            Finding.applicability_status,
            func.count(Finding.id),
        )
        .group_by(Finding.applicability_status)
        .all()
    )
    counts = {state: 0 for state in APPLICABILITY_STATES}
    for state, count in rows:
        if state in counts:
            counts[state] = int(count)

    return [
        DistributionItem(key=state, count=counts[state])
        for state in APPLICABILITY_STATES
    ]


@router.get(
    "/asset-exposure",
    response_model=list[AssetExposureItem],
)
def asset_exposure(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    critical_high_count = func.sum(
        case(
            (
                func.lower(Vulnerability.severity).in_(("critical", "high")),
                1,
            ),
            else_=0,
        )
    )
    affected_count = func.sum(
        case((Finding.applicability_status == "affected", 1), else_=0)
    )

    rows = (
        db.query(
            Asset.id,
            Asset.name,
            Asset.asset_type,
            Asset.criticality,
            affected_count,
            critical_high_count,
            func.max(Finding.updated_at),
        )
        .filter(Asset.owner_id == current_user.id)
        .outerjoin(Finding, Finding.asset_id == Asset.id)
        .outerjoin(
            Vulnerability,
            Finding.vulnerability_id == Vulnerability.id,
        )
        .group_by(
            Asset.id,
            Asset.name,
            Asset.asset_type,
            Asset.criticality,
        )
        .order_by(
            critical_high_count.desc(),
            affected_count.desc(),
            Asset.name.asc(),
        )
        .all()
    )

    return [
        AssetExposureItem(
            asset_id=row[0],
            asset_name=row[1],
            asset_type=row[2],
            criticality=row[3],
            affected_findings=int(row[4] or 0),
            critical_high_findings=int(row[5] or 0),
            latest_finding_at=row[6],
        )
        for row in rows
    ]


@router.get(
    "/recent-findings",
    response_model=list[RecentFindingItem],
)
def recent_findings(
    severity: Optional[str] = Query(default=None),
    applicability: Optional[str] = Query(default=None),
    asset_id: Optional[int] = Query(default=None, ge=1),
    workflow_status: Optional[str] = Query(default=None),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = (
        db.query(Finding, Asset, Vulnerability, Technology, SoftwareVersion)
        .join(Asset, Finding.asset_id == Asset.id)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .outerjoin(
            SoftwareVersion,
            Finding.software_version_id == SoftwareVersion.id,
        )
        .outerjoin(
            Technology,
            SoftwareVersion.technology_id == Technology.id,
        )
        .filter(Asset.owner_id == current_user.id)
    )

    if severity:
        normalized = severity.lower()
        if normalized not in SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid severity filter.",
            )
        query = query.filter(func.lower(Vulnerability.severity) == normalized)

    if applicability:
        if applicability not in APPLICABILITY_STATES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid applicability filter.",
            )
        query = query.filter(
            Finding.applicability_status == applicability
        )

    if asset_id is not None:
        query = query.filter(Finding.asset_id == asset_id)

    if workflow_status:
        query = query.filter(Finding.status == workflow_status)

    if date_from is not None:
        query = query.filter(Finding.updated_at >= date_from)

    if date_to is not None:
        query = query.filter(Finding.updated_at <= date_to)

    rows = (
        query.order_by(Finding.updated_at.desc(), Finding.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return [
        RecentFindingItem(
            finding_id=finding.id,
            asset_id=asset.id,
            asset_name=asset.name,
            product=technology.name if technology else None,
            version=software_version.version if software_version else None,
            cve_id=vulnerability.cve_id,
            title=vulnerability.title,
            severity=vulnerability.severity,
            applicability_status=finding.applicability_status,
            confidence_score=finding.confidence_score,
            workflow_status=finding.status,
            updated_at=finding.updated_at,
        )
        for finding, asset, vulnerability, technology, software_version in rows
    ]


@router.get(
    "/recent-alerts",
    response_model=list[RecentAlertItem],
)
def recent_alerts(
    severity: Optional[str] = Query(default=None),
    acknowledged: Optional[bool] = Query(default=None),
    asset_id: Optional[int] = Query(default=None, ge=1),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = _owned_alerts_query(db, current_user)

    if severity:
        normalized = severity.lower()
        if normalized not in {"info", "low", "medium", "high", "critical"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid alert severity filter.",
            )
        query = query.filter(func.lower(Alert.severity) == normalized)

    if acknowledged is not None:
        query = query.filter(Alert.is_acknowledged.is_(acknowledged))

    if asset_id is not None:
        query = query.filter(Alert.asset_id == asset_id)

    rows = (
        query.order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return [
        RecentAlertItem(
            alert_id=alert.id,
            asset_id=alert.asset_id,
            asset_name=asset_name,
            finding_id=alert.finding_id,
            severity=alert.severity,
            title=alert.title,
            message=alert.message,
            is_acknowledged=alert.is_acknowledged,
            created_at=alert.created_at,
        )
        for alert, asset_name in rows
    ]


@router.get(
    "/threat-intelligence-status",
    response_model=list[ThreatIntelligenceStatusItem],
)
def threat_intelligence_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # The current BackgroundJob model is global (not user-owned), because
    # synchronization jobs update a shared threat-intelligence catalog.
    output = []

    for provider in PROVIDERS:
        latest = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.provider == provider)
            .order_by(BackgroundJob.created_at.desc())
            .first()
        )
        last_success = (
            db.query(BackgroundJob)
            .filter(
                BackgroundJob.provider == provider,
                BackgroundJob.status == "success",
            )
            .order_by(BackgroundJob.end_time.desc())
            .first()
        )

        output.append(
            ThreatIntelligenceStatusItem(
                provider=provider,
                last_successful_sync=(
                    last_success.end_time if last_success else None
                ),
                last_attempt=(
                    latest.end_time or latest.start_time or latest.created_at
                    if latest
                    else None
                ),
                status=latest.status if latest else "not_synced",
                records_processed=(
                    latest.processed_records if latest else 0
                ),
                latest_error=latest.error_summary if latest else None,
            )
        )

    return output
