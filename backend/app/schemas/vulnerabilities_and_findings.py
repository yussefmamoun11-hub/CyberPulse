from datetime import date, datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, model_validator


class VulnerabilityCreate(BaseModel):
    cve_id: str = Field(..., min_length=3, max_length=50)
    title: str = Field(..., min_length=1, max_length=500)
    description: str = Field(..., min_length=1)
    severity: str = Field(..., min_length=1, max_length=50)
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = Field(default=None, max_length=255)
    affected_cpes: Optional[list[str]] = None
    references: Optional[list[str]] = None
    source_id: Optional[int] = None
    published_at: Optional[datetime] = None


class VulnerabilityRead(VulnerabilityCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class ThreatIntelligenceSourceSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    source_type: str
    base_url: Optional[str] = None
    last_synced_at: Optional[datetime] = None


class ProviderAdvisoryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_id: int
    native_id: str
    cve_id: Optional[str] = None
    title: Optional[str] = None
    summary: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    package_ecosystem: Optional[str] = None
    package_name: Optional[str] = None
    affected_ranges: Optional[list[dict[str, Any]]] = None
    aliases: Optional[list[str]] = None
    references: Optional[list[str]] = None
    known_exploited: Optional[bool] = None
    date_added: Optional[date] = None
    due_date: Optional[date] = None
    published_at: Optional[datetime] = None
    modified_at: Optional[datetime] = None
    retrieved_at: datetime
    source: ThreatIntelligenceSourceSummary


class VulnerabilityDetailRead(VulnerabilityRead):
    advisories: list[ProviderAdvisoryRead] = Field(default_factory=list)


class EvidenceCreate(BaseModel):
    finding_id: int
    evidence_type: str = Field(..., min_length=1, max_length=100)
    source_tool: Optional[str] = Field(default=None, max_length=100)
    raw_data: str = Field(..., min_length=1)
    structured_data: Optional[dict[str, Any]] = None


class EvidenceRead(EvidenceCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    collected_at: datetime


class FindingCreate(BaseModel):
    asset_id: int
    vulnerability_id: int
    software_version_id: Optional[int] = None
    status: str = Field(default="open", max_length=50)
    applicability_status: Literal[
        "affected", "not_affected", "unknown", "needs_review"
    ] = "unknown"
    confidence_score: float = Field(default=0.0, ge=0.0, le=1.0)
    applicability_reason: Optional[str] = None


class FindingUpdate(BaseModel):
    asset_id: Optional[int] = None
    vulnerability_id: Optional[int] = None
    software_version_id: Optional[int] = None
    status: Optional[str] = Field(default=None, max_length=50)
    applicability_status: Optional[
        Literal["affected", "not_affected", "unknown", "needs_review"]
    ] = None
    confidence_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    applicability_reason: Optional[str] = None


class FindingRead(FindingCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    detected_at: datetime
    updated_at: datetime


class VulnerabilityMatchInput(BaseModel):
    asset_id: Optional[int] = None
    technology_name: str = Field(..., min_length=1)
    version: Optional[str] = None
    cpe: Optional[str] = None
    cve_ids: list[str] = Field(default_factory=list)


class MatchedVulnerabilityItem(BaseModel):
    cve_id: str
    title: str
    severity: str
    cvss_score: Optional[float] = None
    applicability_status: Literal["affected", "not_affected", "unknown", "needs_review"] = "unknown"
    # Backward-compatible field: None is required for unknown applicability.
    is_applicable: Optional[bool] = None
    confidence_score: float = Field(ge=0.0, le=1.0)
    reason: str

    @model_validator(mode="before")
    @classmethod
    def infer_status_for_legacy_payloads(cls, value):
        if isinstance(value, dict) and "applicability_status" not in value:
            legacy = value.get("is_applicable")
            value = dict(value)
            value["applicability_status"] = (
                "affected" if legacy is True else
                "not_affected" if legacy is False else "unknown"
            )
        return value

    @model_validator(mode="after")
    def validate_legacy_flag(self):
        expected = {
            "affected": True,
            "not_affected": False,
            "unknown": None,
            "needs_review": None,
        }[self.applicability_status]
        if self.is_applicable is not None and self.is_applicable is not expected:
            raise ValueError("is_applicable conflicts with applicability_status")
        if self.is_applicable is None and self.applicability_status != "unknown":
            self.is_applicable = expected
        return self


class VulnerabilityMatchOutput(BaseModel):
    asset_id: Optional[int] = None
    technology_name: str
    version: Optional[str] = None
    matches: list[MatchedVulnerabilityItem] = Field(default_factory=list)