"""Schemas for API key provisioning and management."""

from datetime import datetime

from pydantic import BaseModel, Field


class ApiKeyCreateRequest(BaseModel):
    principal_id: str = Field(..., min_length=3, max_length=64, description="Owner ID / tenant")
    name: str = Field(..., min_length=2, max_length=128, description="Human descriptive key label")
    is_admin: bool = Field(default=False, description="Whether key has administrator rights")


class ApiKeyCreatedResponse(BaseModel):
    id: str
    principal_id: str
    name: str
    prefix: str
    api_key: str = Field(..., description="Plaintext raw key (Emitted only once upon creation)")
    is_admin: bool
    created_at: datetime


class ApiKeyResponse(BaseModel):
    id: str
    principal_id: str
    name: str
    prefix: str
    is_active: bool
    is_admin: bool
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None

    model_config = {"from_attributes": True}
