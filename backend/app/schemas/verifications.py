from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

VerificationMethod = Literal[
    "rescan",
    "version_check",
    "manual_review",
]

VerificationOutcome = Literal[
    "VERIFIED_FIXED",
    "STILL_AFFECTED",
    "UNABLE_TO_VERIFY",
    "NEEDS_REVIEW",
]


class VerificationCreate(BaseModel):
    remediation_id: int | None = Field(default=None, gt=0)
    verification_method: VerificationMethod
    outcome: VerificationOutcome | None = None
    is_resolved: bool | None = None
    notes: str | None = None
    verified_by: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def normalize_outcome(self):
        if self.outcome is None:
            self.outcome = (
                "VERIFIED_FIXED"
                if self.is_resolved is True
                else "NEEDS_REVIEW"
            )

        expected_resolved = self.outcome == "VERIFIED_FIXED"

        if (
            self.is_resolved is not None
            and self.is_resolved != expected_resolved
        ):
            raise ValueError(
                "is_resolved must match the selected verification outcome."
            )

        self.is_resolved = expected_resolved
        return self


class VerificationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_id: int
    remediation_id: int | None
    verification_method: str
    outcome: VerificationOutcome
    is_resolved: bool
    notes: str | None
    verified_by: str | None
    verified_at: datetime
