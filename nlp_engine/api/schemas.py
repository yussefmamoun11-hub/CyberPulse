from typing import Any

from pydantic import BaseModel, Field

from nlp_engine.context.schema import ConversationContext
from nlp_engine.matching.engine import ApplicabilityRule
from nlp_engine.matching.schema import VulnerabilityMatchInput, VulnerabilityMatchResult


class InferenceRequest(BaseModel):
    text: str = Field(min_length=1)
    conversation_id: int | None = None
    context: ConversationContext
    matching_request: VulnerabilityMatchInput | None = None
    matching_rules: list[ApplicabilityRule] = Field(default_factory=list)


class InferenceEntity(BaseModel):
    entity_id: str
    text: str
    entity_type: str
    start_char: int
    end_char: int
    confidence: float


class InferenceRelation(BaseModel):
    relation_id: str
    subject_entity_id: str
    relation_type: str
    object_entity_id: str
    confidence: float
    evidence: str


class InferenceResponse(BaseModel):
    intent: str
    intent_confidence: float = Field(ge=0.0, le=1.0)
    entities: list[InferenceEntity] = Field(default_factory=list)
    relations: list[InferenceRelation] = Field(default_factory=list)
    updated_context: dict[str, Any]
    reply_text: str = Field(min_length=1)
    model_id: str
    processing_status: str = "success"
    matching_results: list[VulnerabilityMatchResult] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    error_information: str | None = None


class ApplicabilityRequest(VulnerabilityMatchInput):
    rules: list[ApplicabilityRule] = Field(default_factory=list)


class ApplicabilityResponse(BaseModel):
    results: list[VulnerabilityMatchResult]
