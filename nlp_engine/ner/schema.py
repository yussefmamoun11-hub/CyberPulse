"""Structured output contract for cybersecurity NER."""

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EntityMention(BaseModel):
    """A detected entity represented by character offsets."""

    model_config = ConfigDict(str_strip_whitespace=True)

    entity_id: str = Field(min_length=1)
    text: str = Field(min_length=1)
    entity_type: str = Field(min_length=1)
    start_char: int = Field(ge=0)
    end_char: int = Field(gt=0)
    confidence: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_offsets(self):
        if self.end_char <= self.start_char:
            raise ValueError("end_char must be greater than start_char")
        return self


class NERResult(BaseModel):
    """NER inference result for one input text."""

    model_config = ConfigDict(str_strip_whitespace=True)

    text: str = Field(min_length=1)
    entities: list[EntityMention] = Field(default_factory=list)
    model_name: str = Field(min_length=1)
