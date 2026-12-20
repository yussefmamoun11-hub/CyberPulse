"""Request schema for authenticated Red Team telemetry ingestion."""
from typing import Any
from pydantic import BaseModel, Field


class SecurityEventCreate(BaseModel):
    event_id: str = Field(min_length=8, max_length=64)
    run_id: str = Field(min_length=8, max_length=64)
    target: str = Field(min_length=1, max_length=500)
    test_id: str = Field(min_length=1, max_length=100)
    category: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=255)
    status: str = Field(min_length=1, max_length=20)
    severity: str = Field(default="INFO", min_length=1, max_length=20)
    summary: str = Field(min_length=1, max_length=4000)
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str | None = Field(default=None, max_length=4000)
    duration_ms: int = Field(default=0, ge=0, le=3600000)
    executed: bool = True
