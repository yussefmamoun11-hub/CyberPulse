from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from nlp_engine.matching.schema import SoftwareComponent, VulnerabilityMatchResult


class IntelligenceLookupRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    product_name: str | None = None
    vendor: str | None = None
    version: str | None = None
    ecosystem: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    advisory_ids: list[str] = Field(default_factory=list)

    @field_validator("cve_ids")
    @classmethod
    def validate_cve_ids(cls, values: list[str]) -> list[str]:
        for value in values:
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", value.strip(), flags=re.IGNORECASE):
                raise ValueError(f"Invalid CVE identifier: {value}")
        return [value.upper() for value in values]

    @field_validator("advisory_ids")
    @classmethod
    def validate_advisory_ids(cls, values: list[str]) -> list[str]:
        for value in values:
            if not re.fullmatch(r"GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", value.strip(), flags=re.IGNORECASE):
                raise ValueError(f"Invalid GitHub Advisory identifier: {value}")
        return [value.upper() for value in values]

    @model_validator(mode="after")
    def require_lookup_target(self):
        if not (self.cve_ids or self.advisory_ids or (self.product_name and self.ecosystem)):
            raise ValueError("Provide a CVE/advisory ID or an exact product name and ecosystem")
        return self


class IntelligenceEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str
    identifier: str
    title: str = ""
    summary: str = ""
    severity: str | None = None
    url: str
    published_at: str | None = None
    updated_at: str | None = None
    retrieved_at: str
    exploited_in_wild: bool | None = None
    required_action: str | None = None
    package_name: str | None = None
    ecosystem: str | None = None
    vulnerable_range: str | None = None
    first_patched_version: str | None = None
    aliases: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class IntelligenceLookupResponse(BaseModel):
    retrieved_at: str
    records: list[IntelligenceEvidence] = Field(default_factory=list)
    sources_checked: list[str] = Field(default_factory=list)
    provider_errors: list[str] = Field(default_factory=list)


class IntelligenceAssessmentRequest(BaseModel):
    component: SoftwareComponent
    vulnerability_ids: list[str] = Field(min_length=1)
    asset_id: str | None = None
    finding_id: str | None = None


class IntelligenceAssessmentResponse(BaseModel):
    asset_id: str | None = None
    finding_id: str | None = None
    lookup: IntelligenceLookupResponse
    matches: list[VulnerabilityMatchResult] = Field(default_factory=list)
    assessment_note: str


class RemediationAssessmentRequest(BaseModel):
    match_status: str
    component: SoftwareComponent
    vulnerability_id: str
    asset_id: str | None = None
    finding_id: str | None = None
    evidence: list[IntelligenceEvidence] = Field(default_factory=list)


class RemediationRecommendation(BaseModel):
    action: str
    basis: str
    source_references: list[str] = Field(default_factory=list)
    asset_id: str | None = None
    finding_id: str | None = None
    execution_status: str = "not_executed"
    verification_required: bool = True


class RemediationAssessmentResponse(BaseModel):
    status: str
    recommendations: list[RemediationRecommendation] = Field(default_factory=list)
    note: str


class VerificationAssessmentRequest(BaseModel):
    asset_id: str | None = None
    finding_id: str | None = None
    remediation_reported_by_user: bool = False
    observed_version: str | None = None
    expected_fixed_version: str | None = None
    technical_check_passed: bool = False
    technical_evidence_reference: str | None = None


class VerificationAssessmentResponse(BaseModel):
    status: str
    asset_id: str | None = None
    finding_id: str | None = None
    verified: bool = False
    explanation: str
    evidence_reference: str | None = None
