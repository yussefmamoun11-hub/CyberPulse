from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ConversationMessage(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    role: Literal["user", "assistant", "system"]
    content: str = Field(min_length=1)


class ConversationContext(BaseModel):
    """Opaque NLP conversation identity with bounded, serializable state."""

    conversation_id: str = Field(min_length=1)
    messages: list[ConversationMessage] = Field(default_factory=list)
    active_entities: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
