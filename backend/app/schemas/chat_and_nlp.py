from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ConversationMessage(BaseModel):
    role: Literal["user", "assistant", "system"]
    content: str = Field(..., min_length=1)


class ConversationContext(BaseModel):
    active_asset_id: Optional[int] = None
    active_cve_id: Optional[str] = None
    active_finding_id: Optional[int] = None
    last_intent: Optional[str] = None

    # Opaque NLP-side ID. Never coerce the persisted integer DB conversation ID.
    nlp_conversation_id: Optional[str] = None
    messages: list[ConversationMessage] = Field(default_factory=list)
    active_entities: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ChatMessageCreate(BaseModel):
    conversation_id: Optional[int] = None
    user_id: Optional[int] = None
    content: str = Field(..., min_length=1)
    context: Optional[ConversationContext] = None


class ConversationCreate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=255)


class ConversationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    context_state: dict[str, object] | None = None



class ConversationContextUpdate(BaseModel):
    """Partial update for a conversation's backend-owned investigation context."""

    active_asset_id: int | None = None
    active_cve_id: str | None = None
    active_finding_id: int | None = None


class ChatMessageRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    conversation_id: int
    sender: str
    content: str
    detected_intent: Optional[str] = None
    extracted_entities: Optional[dict[str, Any]] = None
    created_at: datetime
    nlp_metadata: Optional[dict[str, Any]] = None


class ChatTurnRead(BaseModel):
    conversation: ConversationRead
    user_message: ChatMessageRead
    assistant_message: ChatMessageRead


class ExtractedEntity(BaseModel):
    # Stable NLP mention identity, preserved for downstream relation resolution.
    entity_id: Optional[str] = None
    label: str
    value: str
    start: Optional[int] = None
    end: Optional[int] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class ExtractedRelation(BaseModel):
    # head/tail remain surface text for backward-compatible display.
    head: str
    relation: str
    tail: str
    relation_id: Optional[str] = None
    head_entity_id: Optional[str] = None
    tail_entity_id: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    evidence: Optional[str] = None


class NLPInferenceRequest(BaseModel):
    text: str = Field(..., min_length=1)
    # Persisted Backend conversations use an integer DB primary key.
    conversation_id: Optional[int] = None
    context: Optional[ConversationContext] = None


class NLPInferenceResponse(BaseModel):
    intent: Optional[str] = None
    intent_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    entities: list[ExtractedEntity] = Field(default_factory=list)
    relations: list[ExtractedRelation] = Field(default_factory=list)
    updated_context: Optional[ConversationContext] = None
    reply_text: Optional[str] = None
