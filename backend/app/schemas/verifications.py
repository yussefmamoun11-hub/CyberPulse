from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

VerificationMethod = Literal[
    "rescan",
    "version_check",
    "manual_review",
]


class VerificationCreate(BaseModel):
    remediation_id: int | None = Field(default=None, gt=0)
    verification_method: VerificationMethod
    is_resolved: bool = False
    notes: str | None = None
    verified_by: str | None = Field(default=None, max_length=255)


class VerificationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    remediation_id: int | None
    verification_method: str
    is_resolved: bool
    notes: str | None
    verified_by: str | None
    verified_at: datetime
