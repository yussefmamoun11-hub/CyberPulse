"""Read-only authenticated views over persisted provider advisories."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, func
from sqlalchemy.orm import Session, joinedload

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import User
from app.models.vulnerabilities_and_findings import ProviderAdvisory, ThreatIntelligenceSource

router = APIRouter(prefix="/api/v1/threat-intelligence", tags=["Threat Intelligence Catalog"])


def _serialize(item: ProviderAdvisory) -> dict:
    return {
        "id": item.id,
        "source_id": item.source_id,
        "source_name": item.source.name if item.source else "Unknown",
        "native_id": item.native_id,
        "cve_id": item.cve_id,
        "vulnerability_id": item.vulnerability_id,
        "title": item.title,
        "summary": item.summary,
        "severity": item.severity,
        "cvss_score": item.cvss_score,
        "package_ecosystem": item.package_ecosystem,
        "package_name": item.package_name,
        "affected_ranges": item.affected_ranges or [],
        "aliases": item.aliases or [],
        "references": item.references or [],
        "known_exploited": item.known_exploited,
        "date_added": item.date_added,
        "due_date": item.due_date,
        "published_at": item.published_at,
        "modified_at": item.modified_at,
        "retrieved_at": item.retrieved_at,
    }


@router.get("/advisories")
def list_advisories(
    q: str | None = Query(default=None, max_length=200),
    provider: str | None = Query(default=None, max_length=100),
    ecosystem: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None, max_length=30),
    known_exploited: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(ProviderAdvisory).options(joinedload(ProviderAdvisory.source))
    if provider:
        query = query.join(ThreatIntelligenceSource).filter(ThreatIntelligenceSource.name.ilike(f"%{provider}%"))
    if ecosystem:
        query = query.filter(ProviderAdvisory.package_ecosystem.ilike(f"%{ecosystem}%"))
    if severity:
        query = query.filter(func.lower(ProviderAdvisory.severity) == severity.lower())
    if known_exploited is not None:
        query = query.filter(ProviderAdvisory.known_exploited.is_(known_exploited))
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(or_(
            ProviderAdvisory.cve_id.ilike(term),
            ProviderAdvisory.native_id.ilike(term),
            ProviderAdvisory.title.ilike(term),
            ProviderAdvisory.package_name.ilike(term),
            ProviderAdvisory.summary.ilike(term),
        ))
    total = query.count()
    rows = query.order_by(
        ProviderAdvisory.known_exploited.desc().nullslast(),
        ProviderAdvisory.modified_at.desc().nullslast(),
        ProviderAdvisory.id.desc(),
    ).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_serialize(row) for row in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/summary")
def catalog_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total = db.query(func.count(ProviderAdvisory.id)).scalar() or 0
    cves = db.query(func.count(func.distinct(ProviderAdvisory.cve_id))).filter(ProviderAdvisory.cve_id.isnot(None)).scalar() or 0
    kev = db.query(func.count(ProviderAdvisory.id)).filter(ProviderAdvisory.known_exploited.is_(True)).scalar() or 0
    packages = db.query(func.count(ProviderAdvisory.id)).filter(ProviderAdvisory.package_name.isnot(None)).scalar() or 0
    by_provider = db.query(ThreatIntelligenceSource.name, func.count(ProviderAdvisory.id)).join(
        ProviderAdvisory, ProviderAdvisory.source_id == ThreatIntelligenceSource.id
    ).group_by(ThreatIntelligenceSource.name).order_by(ThreatIntelligenceSource.name).all()
    return {
        "total_advisories": total,
        "distinct_cves": cves,
        "known_exploited_advisories": kev,
        "package_advisories": packages,
        "by_provider": [{"provider": name, "count": count} for name, count in by_provider],
    }
