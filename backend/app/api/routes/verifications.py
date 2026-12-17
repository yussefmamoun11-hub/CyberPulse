from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.conversations_and_actions import (
    RemediationRecord,
    VerificationRecord,
)
from app.models.identity_and_assets import Asset, User
from app.models.vulnerabilities_and_findings import Finding
from app.schemas.verifications import VerificationCreate, VerificationRead

router = APIRouter(
    prefix="/api/v1",
    tags=["Verifications"],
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


def get_owned_verification(
    verification_id: int,
    db: Session,
    current_user: User,
):
    verification = (
        db.query(VerificationRecord)
        .join(Finding)
        .join(Asset)
        .filter(
            VerificationRecord.id == verification_id,
            Asset.owner_id == current_user.id,
        )
        .first()
    )

    if verification is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verification record not found",
        )

    return verification


@router.post(
    "/findings/{finding_id}/verifications",
    response_model=VerificationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_verification(
    finding_id: int,
    verification_data: VerificationCreate,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    get_owned_finding(finding_id, db, current_user)

    if verification_data.remediation_id is not None:
        remediation = (
            db.query(RemediationRecord)
            .filter(
                RemediationRecord.id == verification_data.remediation_id,
                RemediationRecord.finding_id == finding_id,
            )
            .first()
        )

        if remediation is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Remediation record not found for this finding",
            )

    verification = VerificationRecord(
        finding_id=finding_id,
        **verification_data.model_dump(),
    )

    db.add(verification)
    db.commit()
    db.refresh(verification)

    return verification


@router.get(
    "/findings/{finding_id}/verifications",
    response_model=list[VerificationRead],
)
def list_finding_verifications(
    finding_id: int,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    get_owned_finding(finding_id, db, current_user)

    return (
        db.query(VerificationRecord)
        .filter(VerificationRecord.finding_id == finding_id)
        .order_by(VerificationRecord.id.desc())
        .all()
    )


@router.get(
    "/verifications/{verification_id}",
    response_model=VerificationRead,
)
def get_verification(
    verification_id: int,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    return get_owned_verification(
        verification_id,
        db,
        current_user,
    )
