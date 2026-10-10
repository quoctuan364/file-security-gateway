"""Schemas for scan submission, results, and pagination."""

from datetime import datetime

from pydantic import BaseModel, Field

from app.core.state_machine import ScanState


class ScanCreateResponse(BaseModel):
    id: str = Field(..., description="Unique scan identifier (UUIDv4)")
    status: ScanState = Field(..., description="Current lifecycle state of the scan")
    sanitized_filename: str = Field(..., description="Sanitized safe file name")
    file_size_bytes: int = Field(..., description="Total verified size in bytes")
    mime_type: str = Field(..., description="Detected true MIME type")
    sha256_hash: str = Field(..., description="SHA-256 cryptographic digest of the file")
    created_at: datetime = Field(..., description="Submission timestamp")

    model_config = {"from_attributes": True}


class ScanDetailResponse(BaseModel):
    id: str
    principal_id: str
    status: ScanState
    sanitized_filename: str
    file_size_bytes: int
    mime_type: str
    sha256_hash: str
    scanner_engine: str | None = None
    detection_name: str | None = None
    scan_duration_ms: int | None = None
    is_quarantined: bool = False
    error_message: str | None = None
    created_at: datetime
    updated_at: datetime
    retention_expires_at: datetime | None = None

    model_config = {"from_attributes": True}


class ScanListResponse(BaseModel):
    items: list[ScanDetailResponse]
    total: int
    skip: int
    limit: int
