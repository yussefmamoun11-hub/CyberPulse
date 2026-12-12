
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class ThreatIntelligenceSource(Base):
    __tablename__ = "threat_intelligence_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)
    source_type = Column(String(100), nullable=False)
    base_url = Column(String(500), nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerabilities = relationship("Vulnerability", back_populates="source")
    provider_advisories = relationship(
        "ProviderAdvisory",
        back_populates="source",
        cascade="all, delete-orphan",
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(50), index=True, nullable=False)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    affected_cpes = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    source_id = Column(
        Integer,
        ForeignKey("threat_intelligence_sources.id", ondelete="SET NULL"),
        nullable=True,
    )
    published_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    source = relationship("ThreatIntelligenceSource", back_populates="vulnerabilities")
    findings = relationship(
        "Finding",
        back_populates="vulnerability",
        cascade="all, delete-orphan",
    )
    provider_advisories = relationship(
        "ProviderAdvisory",
        back_populates="vulnerability",
    )


class ProviderAdvisory(Base):
    __tablename__ = "provider_advisories"

    id = Column(Integer, primary_key=True, index=True)

    source_id = Column(
        Integer,
        ForeignKey("threat_intelligence_sources.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    native_id = Column(String(255), nullable=False)

    cve_id = Column(String(50), nullable=True, index=True)
    vulnerability_id = Column(
        Integer,
        ForeignKey("vulnerabilities.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    title = Column(String(1000), nullable=True)
    summary = Column(Text, nullable=True)
    severity = Column(String(50), nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)

    package_ecosystem = Column(String(100), nullable=True)
    package_name = Column(String(500), nullable=True)
    affected_ranges = Column(JSON, nullable=True)

    aliases = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    provider_data = Column(JSON, nullable=True)

    known_exploited = Column(Boolean, nullable=True)
    date_added = Column(Date, nullable=True)
    due_date = Column(Date, nullable=True)

    published_at = Column(DateTime(timezone=True), nullable=True)
    modified_at = Column(DateTime(timezone=True), nullable=True)
    retrieved_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
        nullable=False,
    )

    source = relationship("ThreatIntelligenceSource", back_populates="provider_advisories")
    vulnerability = relationship(
        "Vulnerability",
        back_populates="provider_advisories",
    )

    __table_args__ = (
        UniqueConstraint(
            "source_id",
            "native_id",
            name="uq_provider_advisory_source_native_id",
        ),
        Index("ix_provider_advisories_source_cve", "source_id", "cve_id"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    vulnerability_id = Column(
        Integer,
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
    )
    software_version_id = Column(
        Integer,
        ForeignKey("software_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    status = Column(String(50), default="open", index=True, nullable=False)
    applicability_status = Column(
        String(30), default="unknown", server_default="unknown", index=True, nullable=False
    )
    confidence_score = Column(Float, default=0.0, nullable=False)
    applicability_reason = Column(Text, nullable=True)
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
        nullable=False,
    )

    asset = relationship("Asset", back_populates="findings")
    vulnerability = relationship("Vulnerability", back_populates="findings")
    software_version = relationship("SoftwareVersion", back_populates="findings")
    evidence_items = relationship(
        "Evidence",
        back_populates="finding",
        cascade="all, delete-orphan",
    )
    alerts = relationship("Alert", back_populates="finding")
    remediations = relationship(
        "RemediationRecord",
        back_populates="finding",
        cascade="all, delete-orphan",
    )
    verifications = relationship(
        "VerificationRecord",
        back_populates="finding",
        cascade="all, delete-orphan",
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(
        Integer,
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    evidence_type = Column(String(100), nullable=False)
    source_tool = Column(String(100), nullable=True)
    raw_data = Column(Text, nullable=False)
    structured_data = Column(JSON, nullable=True)
    collected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding = relationship("Finding", back_populates="evidence_items")

class BackgroundJob(Base):
    __tablename__ = "background_jobs"

    id = Column(String(36), primary_key=True)
    provider = Column(String(100), nullable=False, index=True)
    status = Column(String(30), nullable=False, default="queued", index=True)

    start_time = Column(DateTime(timezone=True), nullable=True)
    end_time = Column(DateTime(timezone=True), nullable=True)

    processed_records = Column(Integer, nullable=False, default=0)
    failed_records = Column(Integer, nullable=False, default=0)
    error_summary = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
        nullable=False,
    )
