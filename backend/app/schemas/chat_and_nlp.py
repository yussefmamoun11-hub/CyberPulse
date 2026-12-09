from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field


class ConversationContext(BaseModel):
    active_asset_id: Optional[int] = None
    active_cve_id: Optional[str] = None
    active_finding_id: Optional[int] = None
    last_intent: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ChatMessageCreate(BaseModel):
    conversation_id: Optional[int] = None
    user_id: Optional[int] = None
    content: str = Field(..., min_length=1)
    context: Optional[ConversationContext] = None


class ChatMessageRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    conversation_id: int
    sender: str
    content: str
    detected_intent: Optional[str] = None
    extracted_entities: Optional[dict[str, Any]] = None
    created_at: datetime


class ExtractedEntity(BaseModel):
    label: str
    value: str
    start: Optional[int] = None
    end: Optional[int] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class ExtractedRelation(BaseModel):
    head: str
    relation: str
    tail: str
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    evidence: Optional[str] = None


class NLPInferenceRequest(BaseModel):
    text: str = Field(..., min_length=1)
    conversation_id: Optional[int] = None
    context: Optional[ConversationContext] = None


class NLPInferenceResponse(BaseModel):
    intent: Optional[str] = None
    intent_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    entities: list[ExtractedEntity] = Field(default_factory=list)
    relations: list[ExtractedRelation] = Field(default_factory=list)
    updated_context: Optional[ConversationContext] = None
    reply_text: Optional[str] = None