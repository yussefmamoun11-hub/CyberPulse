from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class ThreatIntelligenceSource(Base):
    __tablename__ = "threat_intelligence_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)  # e.g., NVD, CISA KEV, Exploit-DB
    source_type = Column(String(100), nullable=False)  # feed, api, advisory
    base_url = Column(String(500), nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    vulnerabilities = relationship("Vulnerability", back_populates="source")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(50), index=True, nullable=False)  # low, medium, high, critical
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    affected_cpes = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    source_id = Column(Integer, ForeignKey("threat_intelligence_sources.id", ondelete="SET NULL"), nullable=True)
    published_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    source = relationship("ThreatIntelligenceSource", back_populates="vulnerabilities")
    findings = relationship("Finding", back_populates="vulnerability", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False)
    software_version_id = Column(Integer, ForeignKey("software_versions.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(50), default="open", index=True, nullable=False)  # open, confirmed, mitigated, false_positive
    confidence_score = Column(Float, default=0.0, nullable=False)
    applicability_reason = Column(Text, nullable=True)
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    asset = relationship("Asset", back_populates="findings")
    vulnerability = relationship("Vulnerability", back_populates="findings")
    software_version = relationship("SoftwareVersion", back_populates="findings")
    evidence_items = relationship("Evidence", back_populates="finding", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="finding")
    remediations = relationship("RemediationRecord", back_populates="finding", cascade="all, delete-orphan")
    verifications = relationship("VerificationRecord", back_populates="finding", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    evidence_type = Column(String(100), nullable=False)  # banner, config_snippet, package_list, nlp_extraction, log
    source_tool = Column(String(100), nullable=True)
    raw_data = Column(Text, nullable=False)
    structured_data = Column(JSON, nullable=True)
    collected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding = relationship("Finding", back_populates="evidence_items")