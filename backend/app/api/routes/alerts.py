from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import Asset, User
from app.models.conversations_and_actions import Alert, utcnow
from app.models.vulnerabilities_and_findings import Finding
from app.schemas.alerts import AlertCreate, AlertRead


router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["Alerts"],
)

VALID_ALERT_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}

VALID_ALERT_STATUSES = {
    "acknowledged",
    "unacknowledged",
}


def get_owned_alert_query(db: Session, current_user: User):
    return (
        db.query(Alert)
        .outerjoin(Asset, Alert.asset_id == Asset.id)
        .outerjoin(Finding, Alert.finding_id == Finding.id)
        .filter(
            or_(
                Asset.owner_id == current_user.id,
                Finding.asset.has(Asset.owner_id == current_user.id),
            )
        )
    )


def validate_alert_data(data: AlertCreate, db: Session, current_user: User):
    if data.asset_id is None and data.finding_id is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="An asset_id or finding_id is required",
        )

    severity = data.severity.lower()

    if severity not in VALID_ALERT_SEVERITIES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid alert severity",
        )

    asset = None
    finding = None

    if data.asset_id is not None:
        asset = (
            db.query(Asset)
            .filter(
                Asset.id == data.asset_id,
                Asset.owner_id == current_user.id,
            )
            .first()
        )

        if asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Asset not found",
            )

    if data.finding_id is not None:
        finding = (
            db.query(Finding)
            .join(Asset, Finding.asset_id == Asset.id)
            .filter(
                Finding.id == data.finding_id,
                Asset.owner_id == current_user.id,
            )
            .first()
        )

        if finding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Finding not found",
            )

    if asset is not None and finding is not None:
        if finding.asset_id != asset.id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Finding does not belong to the specified asset",
            )

    return asset, finding


@router.post(
    "",
    response_model=AlertRead,
    status_code=status.HTTP_201_CREATED,
)
def create_alert(
    alert_data: AlertCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset, finding = validate_alert_data(
        alert_data,
        db,
        current_user,
    )

    asset_id = (
        asset.id if asset is not None
        else finding.asset_id
    )

    alert = Alert(
        asset_id=asset_id,
        finding_id=finding.id if finding is not None else None,
        severity=alert_data.severity.lower(),
        title=alert_data.title,
        message=alert_data.message,
        is_acknowledged=False,
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert


@router.get(
    "",
    response_model=list[AlertRead],
)
def get_alerts(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = get_owned_alert_query(db, current_user)

    if severity is not None:
        normalized_severity = severity.lower()

        if normalized_severity not in VALID_ALERT_SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid alert severity filter",
            )

        query = query.filter(
            Alert.severity == normalized_severity
        )

    if status_filter is not None:
        normalized_status = status_filter.lower()

        if normalized_status not in VALID_ALERT_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid alert status filter",
            )

        query = query.filter(
            Alert.is_acknowledged
            == (normalized_status == "acknowledged")
        )

    return query.order_by(Alert.id.desc()).all()


@router.get(
    "/{alert_id}",
    response_model=AlertRead,
)
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = (
        get_owned_alert_query(db, current_user)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )

    return alert


@router.patch(
    "/{alert_id}/acknowledge",
    response_model=AlertRead,
)
def acknowledge_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = (
        get_owned_alert_query(db, current_user)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )

    if not alert.is_acknowledged:
        alert.is_acknowledged = True
        alert.acknowledged_at = utcnow()

        db.commit()
        db.refresh(alert)

    return alert