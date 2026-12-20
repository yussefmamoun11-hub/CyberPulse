from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SoftwareComponent(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    product_name: str = Field(min_length=1)
    vendor: str | None = None
    version: str | None = None
    ecosystem: str | None = None
    product_identifier: str | None = None
    version_scheme: Literal["pep440", "semver"] | None = None


class VulnerabilityMatchInput(BaseModel):
    components: list[SoftwareComponent] = Field(min_length=1)
    vulnerability_ids: list[str] = Field(min_length=1)


class VulnerabilityMatchResult(BaseModel):
    """Four-state evidence-backed applicability result."""

    vulnerability_id: str = Field(min_length=1)
    component: SoftwareComponent
    status: Literal["affected", "not_affected", "unknown", "needs_review"]
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    source_references: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1)
