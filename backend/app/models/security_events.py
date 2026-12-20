"""Persisted, user-scoped Red Team telemetry events for the live dashboard."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint

from app.database.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True)
    event_id = Column(String(64), nullable=False)
    run_id = Column(String(64), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    target = Column(String(500), nullable=False)
    test_id = Column(String(100), nullable=False)
    category = Column(String(100), nullable=False)
    title = Column(String(255), nullable=False)
    status = Column(String(20), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="INFO")
    summary = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=False, default=dict)
    recommendation = Column(Text, nullable=True)
    duration_ms = Column(Integer, nullable=False, default=0)
    executed = Column(Boolean, nullable=False, default=True)
    source = Column(String(80), nullable=False, default="CyberPulse Red Team")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    __table_args__ = (
        UniqueConstraint("event_id", name="uq_security_events_event_id"),
        Index("ix_security_events_user_created", "user_id", "created_at"),
    )
