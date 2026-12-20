"""Structured output contract for cybersecurity relation extraction."""

from pydantic import BaseModel, ConfigDict, Field


class ExtractedRelation(BaseModel):
    """A relation between two previously detected entity mentions."""

    model_config = ConfigDict(str_strip_whitespace=True)

    relation_id: str = Field(min_length=1)
    subject_entity_id: str = Field(min_length=1)
    relation_type: str = Field(min_length=1)
    object_entity_id: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str = Field(min_length=1)


class RelationExtractionResult(BaseModel):
    """Relations extracted from an input text."""

    text: str = Field(min_length=1)
    relations: list[ExtractedRelation] = Field(default_factory=list)
    model_name: str = Field(min_length=1)
