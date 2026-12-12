from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, SoftwareVersion, User
from app.models.vulnerabilities_and_findings import (
    Evidence,
    Finding,
    ProviderAdvisory,
    ThreatIntelligenceSource,
    Vulnerability,
)
from app.schemas.vulnerabilities_and_findings import (
    EvidenceCreate,
    EvidenceRead,
    FindingCreate,
    FindingRead,
    FindingUpdate,
    VulnerabilityCreate,
    VulnerabilityDetailRead,
    VulnerabilityRead,
)

router = APIRouter(
    prefix="/api/v1",
    tags=["Vulnerabilities and Findings"],
)

VALID_SEVERITIES = {"low", "medium", "high", "critical"}

VALID_FINDING_STATUSES = {
    "open",
    "confirmed",
    "mitigated",
    "false_positive",
}


def validate_vulnerability_data(data, db):
    severity = data.severity.lower()

    if severity not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid severity",
        )

    if data.source_id is not None:
        source = db.query(ThreatIntelligenceSource).filter(
            ThreatIntelligenceSource.id == data.source_id
        ).first()

        if source is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Threat intelligence source not found",
            )


def validate_finding_data(data, db, current_user):
    if data.status not in VALID_FINDING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid finding status",
        )

    asset = db.query(Asset).filter(
        Asset.id == data.asset_id,
        Asset.owner_id == current_user.id,
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    vulnerability = db.query(Vulnerability).filter(
        Vulnerability.id == data.vulnerability_id
    ).first()

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    if data.software_version_id is not None:
        software_version = db.query(SoftwareVersion).filter(
            SoftwareVersion.id == data.software_version_id,
            SoftwareVersion.asset_id == data.asset_id,
        ).first()

        if software_version is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Software version not found for this asset",
            )


# ==================== VULNERABILITIES ====================

@router.post(
    "/vulnerabilities",
    response_model=VulnerabilityRead,
    status_code=status.HTTP_201_CREATED,
)
def create_vulnerability(
    vulnerability_data: VulnerabilityCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    validate_vulnerability_data(vulnerability_data, db)

    existing = db.query(Vulnerability).filter(
        Vulnerability.cve_id == vulnerability_data.cve_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Vulnerability already exists",
        )

    payload = vulnerability_data.model_dump()
    payload["severity"] = payload["severity"].lower()

    vulnerability = Vulnerability(**payload)

    db.add(vulnerability)
    db.commit()
    db.refresh(vulnerability)

    return vulnerability


@router.get(
    "/vulnerabilities",
    response_model=list[VulnerabilityRead],
)
def get_vulnerabilities(
    cve_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Vulnerability)

    if cve_id:
        query = query.filter(
            Vulnerability.cve_id.ilike(f"%{cve_id}%")
        )

    if severity:
        normalized_severity = severity.lower()

        if normalized_severity not in VALID_SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid severity filter",
            )

        query = query.filter(
            Vulnerability.severity == normalized_severity
        )

    return query.order_by(Vulnerability.id.desc()).all()


@router.get(
    "/vulnerabilities/by-cve/{cve_id}",
    response_model=VulnerabilityDetailRead,
)
def get_vulnerability_by_cve(
    cve_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    normalized_cve_id = cve_id.strip().upper()
    vulnerability = db.query(Vulnerability).filter(
        func.upper(Vulnerability.cve_id) == normalized_cve_id
    ).first()

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    advisories = (
        db.query(ProviderAdvisory)
        .options(joinedload(ProviderAdvisory.source))
        .filter(
            or_(
                ProviderAdvisory.vulnerability_id == vulnerability.id,
                func.upper(ProviderAdvisory.cve_id) == normalized_cve_id,
            )
        )
        .order_by(ProviderAdvisory.source_id, ProviderAdvisory.native_id)
        .all()
    )

    vulnerability_data = VulnerabilityRead.model_validate(
        vulnerability
    ).model_dump()

    return VulnerabilityDetailRead(
        **vulnerability_data,
        advisories=advisories,
    )


@router.get(
    "/vulnerabilities/{vulnerability_id}",
    response_model=VulnerabilityRead,
)
def get_vulnerability(
    vulnerability_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vulnerability = db.query(Vulnerability).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    return vulnerability


@router.put(
    "/vulnerabilities/{vulnerability_id}",
    response_model=VulnerabilityRead,
)
def update_vulnerability(
    vulnerability_id: int,
    vulnerability_data: VulnerabilityCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vulnerability = db.query(Vulnerability).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    validate_vulnerability_data(vulnerability_data, db)

    duplicate = db.query(Vulnerability).filter(
        Vulnerability.cve_id == vulnerability_data.cve_id,
        Vulnerability.id != vulnerability_id,
    ).first()

    if duplicate:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="CVE ID already exists",
        )

    payload = vulnerability_data.model_dump()
    payload["severity"] = payload["severity"].lower()

    for field, value in payload.items():
        setattr(vulnerability, field, value)

    db.commit()
    db.refresh(vulnerability)

    return vulnerability


@router.delete(
    "/vulnerabilities/{vulnerability_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_vulnerability(
    vulnerability_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    vulnerability = db.query(Vulnerability).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found",
        )

    if vulnerability.findings:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete vulnerability while findings reference it",
        )

    db.delete(vulnerability)
    db.commit()


# ==================== FINDINGS ====================

@router.post(
    "/findings",
    response_model=FindingRead,
    status_code=status.HTTP_201_CREATED,
)
def create_finding(
    finding_data: FindingCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    validate_finding_data(finding_data, db, current_user)

    finding = Finding(**finding_data.model_dump())

    db.add(finding)
    db.commit()
    db.refresh(finding)

    return finding


@router.get(
    "/findings",
    response_model=list[FindingRead],
)
def get_findings(
    asset_id: int | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = (
        db.query(Finding)
        .join(Asset)
        .filter(Asset.owner_id == current_user.id)
    )

    if asset_id is not None:
        query = query.filter(Finding.asset_id == asset_id)

    if finding_status:
        if finding_status not in VALID_FINDING_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid finding status filter",
            )

        query = query.filter(Finding.status == finding_status)

    if severity:
        normalized_severity = severity.lower()

        if normalized_severity not in VALID_SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid severity filter",
            )

        query = query.join(Vulnerability).filter(
            Vulnerability.severity == normalized_severity
        )

    return query.order_by(Finding.id.desc()).all()


@router.get(
    "/assets/{asset_id}/findings",
    response_model=list[FindingRead],
)
def get_asset_findings(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = db.query(Asset).filter(
        Asset.id == asset_id,
        Asset.owner_id == current_user.id,
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    return (
        db.query(Finding)
        .filter(Finding.asset_id == asset_id)
        .order_by(Finding.id.desc())
        .all()
    )


@router.get(
    "/findings/{finding_id}",
    response_model=FindingRead,
)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .join(Asset)
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    return finding


@router.put(
    "/findings/{finding_id}",
    response_model=FindingRead,
)
def update_finding(
    finding_id: int,
    finding_data: FindingCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .join(Asset)
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    validate_finding_data(finding_data, db, current_user)

    for field, value in finding_data.model_dump().items():
        setattr(finding, field, value)

    db.commit()
    db.refresh(finding)

    return finding


@router.patch(
    "/findings/{finding_id}",
    response_model=FindingRead,
)
def patch_finding(
    finding_id: int,
    finding_data: FindingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .join(Asset)
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    changes = finding_data.model_dump(exclude_unset=True)
    merged = {
        "asset_id": finding.asset_id,
        "vulnerability_id": finding.vulnerability_id,
        "software_version_id": finding.software_version_id,
        "status": finding.status,
        "applicability_status": finding.applicability_status,
        "confidence_score": finding.confidence_score,
        "applicability_reason": finding.applicability_reason,
    }
    merged.update(changes)

    validated = FindingCreate.model_validate(merged)
    validate_finding_data(validated, db, current_user)

    for field, value in changes.items():
        setattr(finding, field, value)

    db.commit()
    db.refresh(finding)
    return finding


@router.delete(
    "/findings/{finding_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    finding = (
        db.query(Finding)
        .join(Asset)
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    db.delete(finding)
    db.commit()


# ==================== EVIDENCE ====================

def get_owned_finding(finding_id, db, current_user):
    finding = (
        db.query(Finding)
        .join(Asset)
        .filter(
            Finding.id == finding_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    return finding


@router.post(
    "/findings/{finding_id}/evidence",
    response_model=EvidenceRead,
    status_code=status.HTTP_201_CREATED,
)
def create_evidence(
    finding_id: int,
    evidence_data: EvidenceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if evidence_data.finding_id != finding_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Evidence finding_id does not match the URL",
        )

    get_owned_finding(finding_id, db, current_user)

    evidence = Evidence(
        finding_id=finding_id,
        evidence_type=evidence_data.evidence_type,
        source_tool=evidence_data.source_tool,
        raw_data=evidence_data.raw_data,
        structured_data=evidence_data.structured_data,
    )

    db.add(evidence)
    db.commit()
    db.refresh(evidence)

    return evidence


@router.get(
    "/findings/{finding_id}/evidence",
    response_model=list[EvidenceRead],
)
def get_finding_evidence(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_finding(finding_id, db, current_user)

    return (
        db.query(Evidence)
        .filter(Evidence.finding_id == finding_id)
        .order_by(Evidence.id.desc())
        .all()
    )


@router.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceRead,
)
def get_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    evidence = (
        db.query(Evidence)
        .join(Finding)
        .join(Asset)
        .filter(
            Evidence.id == evidence_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if evidence is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found",
        )

    return evidence