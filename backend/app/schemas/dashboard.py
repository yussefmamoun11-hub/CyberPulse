"""Typed response contracts for user-scoped dashboard aggregations."""
from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class DashboardOverview(BaseModel):
    total_assets: int
    total_technologies: int
    total_unique_vulnerabilities: int
    total_findings: int
    affected_findings: int
    open_alerts: int


class DistributionItem(BaseModel):
    key: str
    count: int


class AssetExposureItem(BaseModel):
    asset_id: int
    asset_name: str
    asset_type: str
    criticality: str
    affected_findings: int
    critical_high_findings: int
    latest_finding_at: Optional[datetime] = None


class RecentFindingItem(BaseModel):
    finding_id: int
    asset_id: int
    asset_name: str
    product: Optional[str] = None
    version: Optional[str] = None
    cve_id: str
    title: str
    severity: str
    applicability_status: str
    confidence_score: float
    workflow_status: str
    updated_at: datetime


class RecentAlertItem(BaseModel):
    alert_id: int
    asset_id: Optional[int] = None
    asset_name: Optional[str] = None
    finding_id: Optional[int] = None
    severity: str
    title: str
    message: str
    is_acknowledged: bool
    created_at: datetime


class ThreatIntelligenceStatusItem(BaseModel):
    provider: str
    last_successful_sync: Optional[datetime] = None
    last_attempt: Optional[datetime] = None
    status: str
    records_processed: int
    latest_error: Optional[str] = None
