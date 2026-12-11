from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, User
from app.models.vulnerabilities_and_findings import Finding
from app.models.conversations_and_actions import RemediationRecord, utcnow
from app.schemas.remediations import (
    RemediationCreate,
    RemediationRead,
    RemediationUpdate,
)


router = APIRouter(
    prefix="/api/v1",
    tags=["Remediations"],
)


def get_owned_finding(
    finding_id: int,
    db: Session,
    current_user: User,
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


def get_owned_remediation(
    remediation_id: int,
    db: Session,
    current_user: User,
):
    remediation = (
        db.query(RemediationRecord)
        .join(Finding)
        .join(Asset)
        .filter(
            RemediationRecord.id == remediation_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if remediation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remediation record not found",
        )

    return remediation


@router.post(
    "/findings/{finding_id}/remediations",
    response_model=RemediationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_remediation(
    finding_id: int,
    remediation_data: RemediationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_finding(finding_id, db, current_user)

    completed_at = (
        utcnow()
        if remediation_data.status == "completed"
        else None
    )

    remediation = RemediationRecord(
        finding_id=finding_id,
        **remediation_data.model_dump(),
        completed_at=completed_at,
    )

    db.add(remediation)
    db.commit()
    db.refresh(remediation)

    return remediation


@router.get(
    "/findings/{finding_id}/remediations",
    response_model=list[RemediationRead],
)
def list_finding_remediations(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_owned_finding(finding_id, db, current_user)

    return (
        db.query(RemediationRecord)
        .filter(RemediationRecord.finding_id == finding_id)
        .order_by(RemediationRecord.id.desc())
        .all()
    )


@router.get(
    "/remediations/{remediation_id}",
    response_model=RemediationRead,
)
def get_remediation(
    remediation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_owned_remediation(
        remediation_id,
        db,
        current_user,
    )


@router.patch(
    "/remediations/{remediation_id}",
    response_model=RemediationRead,
)
def update_remediation(
    remediation_id: int,
    remediation_data: RemediationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    remediation = get_owned_remediation(
        remediation_id,
        db,
        current_user,
    )

    updates = remediation_data.model_dump(exclude_unset=True)

    if "status" in updates and updates["status"] is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Status cannot be null",
        )

    if (
        updates.get("status") == "completed"
        and remediation.completed_at is None
    ):
        remediation.completed_at = utcnow()

    for field, value in updates.items():
        setattr(remediation, field, value)

    db.commit()
    db.refresh(remediation)

    return remediation