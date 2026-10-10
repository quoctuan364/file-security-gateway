"""Common shared schemas for API responses and errors."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    """Standardized error response payload."""

    detail: str = Field(..., description="Human-readable error description")
    code: str = Field(..., description="Machine-readable error classification code")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp of the error occurrence",
    )
    request_id: str | None = Field(None, description="Correlation request ID if present")


class HealthStatus(BaseModel):
    """Health check response schema."""

    status: str = Field(..., description="System operational status (healthy/unhealthy)")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)
