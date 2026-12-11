
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


RemediationStatus = Literal[
    "planned",
    "in_progress",
    "completed",
    "failed",
]

RemediationSource = Literal[
    "recommended",
    "user_reported",
]


class RemediationCreate(BaseModel):
    action_type: str = Field(..., min_length=1, max_length=100)
    action_source: RemediationSource = "recommended"
    summary: str = Field(..., min_length=1, max_length=500)
    steps_taken: str | None = None
    status: RemediationStatus = "planned"
    performed_by: str | None = Field(default=None, max_length=255)


class RemediationUpdate(BaseModel):
    action_type: str | None = Field(default=None, min_length=1, max_length=100)
    summary: str | None = Field(default=None, min_length=1, max_length=500)
    steps_taken: str | None = None
    status: RemediationStatus | None = None
    performed_by: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def validate_update(self):
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided")

        for field in ("action_type", "summary", "status"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")

        return self


class RemediationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    action_type: str
    action_source: RemediationSource
    summary: str
    steps_taken: str | None
    status: str
    performed_by: str | None
    created_at: datetime
    completed_at: datetime | None
