"""CyberPulse live Red Team event ingestion and Dashboard feed."""
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database.session import get_db
from app.models.identity_and_assets import User
from app.models.security_events import SecurityEvent
from app.schemas.security_events import SecurityEventCreate

# CyberPulse live Red Team event ingestion
router = APIRouter(prefix="/api/v1", tags=["Security Events"])

ALLOWED_STATUSES = {"PASS", "FINDING", "REVIEW", "INFO", "SKIPPED", "ERROR"}
ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _serialize(event: SecurityEvent) -> dict:
    return {
        "id": event.id,
        "event_id": event.event_id,
        "run_id": event.run_id,
        "target": event.target,
        "test_id": event.test_id,
        "category": event.category,
        "title": event.title,
        "status": event.status,
        "severity": event.severity,
        "summary": event.summary,
        "evidence": event.evidence or {},
        "recommendation": event.recommendation,
        "duration_ms": event.duration_ms,
        "executed": event.executed,
        "source": event.source,
        "created_at": event.created_at,
    }


@router.post("/security-events", status_code=status.HTTP_201_CREATED)
def ingest_security_event(
    payload: SecurityEventCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    normalized_status = payload.status.upper()
    normalized_severity = payload.severity.upper()
    if normalized_status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=422, detail="Unsupported event status.")
    if normalized_severity not in ALLOWED_SEVERITIES:
        raise HTTPException(status_code=422, detail="Unsupported event severity.")

    existing = db.query(SecurityEvent).filter(
        SecurityEvent.event_id == payload.event_id
    ).first()
    if existing is not None:
        if existing.user_id != current_user.id:
            raise HTTPException(status_code=409, detail="Event identifier already exists.")
        return _serialize(existing)

    evidence = payload.evidence or {}
    try:
        encoded = json.dumps(evidence, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        evidence = {"evidence_serialization": "omitted"}
        encoded = "{}"
    if len(encoded) > 12000:
        evidence = {
            "truncated": True,
            "original_size_bytes": len(encoded.encode("utf-8")),
            "top_level_keys": list(evidence.keys())[:40],
        }

    event = SecurityEvent(
        event_id=payload.event_id,
        run_id=payload.run_id,
        user_id=current_user.id,
        target=payload.target,
        test_id=payload.test_id,
        category=payload.category,
        title=payload.title,
        status=normalized_status,
        severity=normalized_severity,
        summary=payload.summary,
        evidence=evidence,
        recommendation=payload.recommendation,
        duration_ms=payload.duration_ms,
        executed=payload.executed,
        source="CyberPulse Red Team",
        created_at=datetime.now(timezone.utc),
    )
    db.add(event)
    try:
        db.commit()
        db.refresh(event)
    except IntegrityError:
        db.rollback()
        existing = db.query(SecurityEvent).filter(
            SecurityEvent.event_id == payload.event_id,
            SecurityEvent.user_id == current_user.id,
        ).first()
        if existing is None:
            raise HTTPException(status_code=409, detail="Could not store telemetry event.")
        return _serialize(existing)
    return _serialize(event)


@router.get("/dashboard/live-events")
def list_live_security_events(
    limit: int = Query(default=25, ge=1, le=100),
    run_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityEvent).filter(SecurityEvent.user_id == current_user.id)
    if run_id:
        query = query.filter(SecurityEvent.run_id == run_id)
    rows = (
        query.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())
        .limit(limit)
        .all()
    )
    return [_serialize(event) for event in rows]
