from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    full_name = Column(String(255), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="analyst", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    assets = relationship("Asset", back_populates="owner")
    conversations = relationship("Conversation", back_populates="user")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), index=True, nullable=False)
    asset_type = Column(String(100), nullable=False)  # server, workstation, web_app, network_device
    ip_address = Column(String(45), index=True, nullable=True)
    hostname = Column(String(255), index=True, nullable=True)
    environment = Column(String(50), default="production", nullable=False)  # production, staging, dev
    criticality = Column(String(50), default="medium", nullable=False)  # low, medium, high, critical
    description = Column(Text, nullable=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    owner = relationship("User", back_populates="assets")
    software_versions = relationship("SoftwareVersion", back_populates="asset", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="asset", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="asset")


class Technology(Base):
    __tablename__ = "technologies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, index=True, nullable=False)
    vendor = Column(String(255), index=True, nullable=True)
    category = Column(String(100), nullable=False)  # os, web_server, database, framework, library
    cpe_prefix = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    versions = relationship("SoftwareVersion", back_populates="technology", cascade="all, delete-orphan")


class SoftwareVersion(Base):
    __tablename__ = "software_versions"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    technology_id = Column(Integer, ForeignKey("technologies.id", ondelete="CASCADE"), nullable=False)
    version = Column(String(100), index=True, nullable=False)
    cpe = Column(String(255), index=True, nullable=True)
    install_path = Column(String(500), nullable=True)
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    asset = relationship("Asset", back_populates="software_versions")
    technology = relationship("Technology", back_populates="versions")
    findings = relationship("Finding", back_populates="software_version")