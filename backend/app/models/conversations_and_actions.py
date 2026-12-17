from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    title = Column(String(255), default="New Security Session", nullable=False)
    context_state = Column(JSON, nullable=True)  # stores active asset_id, cve_id, intent context
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="conversations")
    messages = relationship("Message", back_populates="conversation", cascade="all, delete-orphan")


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False)
    sender = Column(String(50), nullable=False)  # user, assistant, system
    content = Column(Text, nullable=False)
    detected_intent = Column(String(100), nullable=True)
    extracted_entities = Column(JSON, nullable=True)
    nlp_metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    conversation = relationship("Conversation", back_populates="messages")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=True)
    severity = Column(String(50), index=True, nullable=False)  # info, low, medium, high, critical
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    is_acknowledged = Column(Boolean, default=False, nullable=False)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    asset = relationship("Asset", back_populates="alerts")
    finding = relationship("Finding", back_populates="alerts")


class RemediationRecord(Base):
    __tablename__ = "remediation_records"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    action_type = Column(String(100), nullable=False)  # patch, config_change, firewall_rule, upgrade
    action_source = Column(
        String(50),
        default="recommended",
        server_default="recommended",
        nullable=False,
    )
    summary = Column(String(500), nullable=False)
    steps_taken = Column(Text, nullable=True)
    status = Column(String(50), default="planned", nullable=False)  # planned, in_progress, completed, failed
    performed_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    finding = relationship("Finding", back_populates="remediations")


class VerificationRecord(Base):
    __tablename__ = "verification_records"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    remediation_id = Column(Integer, ForeignKey("remediation_records.id", ondelete="SET NULL"), nullable=True)
    verification_method = Column(String(100), nullable=False)  # rescan, version_check, manual_review
    outcome = Column(
        String(30),
        default="NEEDS_REVIEW",
        server_default="NEEDS_REVIEW",
        nullable=False,
    )
    is_resolved = Column(Boolean, default=False, nullable=False)
    notes = Column(Text, nullable=True)
    verified_by = Column(String(255), nullable=True)
    verified_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding = relationship("Finding", back_populates="verifications")
