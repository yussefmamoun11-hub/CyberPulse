"""Input and output contracts for vulnerability applicability matching."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SoftwareComponent(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    product_name: str = Field(min_length=1)
    vendor: str | None = None
    version: str = Field(min_length=1)
    ecosystem: str | None = None


class VulnerabilityMatchInput(BaseModel):
    """Software inventory and vulnerability identifiers to evaluate."""

    components: list[SoftwareComponent] = Field(min_length=1)
    vulnerability_ids: list[str] = Field(min_length=1)


class VulnerabilityMatchResult(BaseModel):
    """Evidence-backed applicability result.

    'unknown' must be used when available evidence is insufficient.
    """

    vulnerability_id: str = Field(min_length=1)
    component: SoftwareComponent
    status: Literal["affected", "not_affected", "unknown"]
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1)
