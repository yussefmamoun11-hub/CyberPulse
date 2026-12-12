from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


class AssetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    asset_type: str = Field(..., min_length=1, max_length=100)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    hostname: Optional[str] = Field(default=None, max_length=255)
    environment: str = Field(default="production", max_length=50)
    criticality: str = Field(default="medium", max_length=50)
    description: Optional[str] = None
    owner_id: Optional[int] = None


class AssetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    asset_type: Optional[str] = Field(default=None, min_length=1, max_length=100)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    hostname: Optional[str] = Field(default=None, max_length=255)
    environment: Optional[str] = Field(default=None, max_length=50)
    criticality: Optional[str] = Field(default=None, max_length=50)
    description: Optional[str] = None


class AssetRead(AssetCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


class TechnologyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    vendor: Optional[str] = Field(default=None, max_length=255)
    category: str = Field(..., min_length=1, max_length=100)
    cpe_prefix: Optional[str] = Field(default=None, max_length=255)


class TechnologyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    vendor: Optional[str] = Field(default=None, max_length=255)
    category: Optional[str] = Field(default=None, min_length=1, max_length=100)
    cpe_prefix: Optional[str] = Field(default=None, max_length=255)


class TechnologyRead(TechnologyCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class SoftwareVersionCreate(BaseModel):
    asset_id: int
    technology_id: int
    version: str = Field(..., min_length=1, max_length=100)
    cpe: Optional[str] = Field(default=None, max_length=255)
    install_path: Optional[str] = Field(default=None, max_length=500)


class SoftwareVersionUpdate(BaseModel):
    asset_id: Optional[int] = None
    technology_id: Optional[int] = None
    version: Optional[str] = Field(default=None, min_length=1, max_length=100)
    cpe: Optional[str] = Field(default=None, max_length=255)
    install_path: Optional[str] = Field(default=None, max_length=500)


class AssetTechnologyCreate(BaseModel):
    technology_id: int
    version: str = Field(..., min_length=1, max_length=100)
    cpe: Optional[str] = Field(default=None, max_length=255)
    install_path: Optional[str] = Field(default=None, max_length=500)


class SoftwareVersionRead(SoftwareVersionCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    detected_at: datetime
