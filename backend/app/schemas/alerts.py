from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class AlertCreate(BaseModel):
    asset_id: int | None = None
    finding_id: int | None = None
    severity: str = Field(..., min_length=1, max_length=50)
    title: str = Field(..., min_length=1, max_length=255)
    message: str = Field(..., min_length=1)


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int | None
    finding_id: int | None
    severity: str
    title: str
    message: str
    is_acknowledged: bool
    acknowledged_at: datetime | None
    created_at: datetime