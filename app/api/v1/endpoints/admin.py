"""Admin management endpoints (Key provisioning, revocation, audit trail)."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_admin_key
from app.auth.service import AuthService
from app.database import get_db
from app.models.api_key import ApiKey
from app.models.audit import AuditEvent
from app.schemas.api_key import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyResponse,
)

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Provision a new API key (Admin only)",
)
def create_api_key(
    req: ApiKeyCreateRequest,
    admin_key: ApiKey = Depends(get_current_admin_key),
    db: Session = Depends(get_db),
):
    service = AuthService(db)
    api_key_record, raw_key = service.create_api_key(
        principal_id=req.principal_id,
        name=req.name,
        is_admin=req.is_admin,
    )
    return ApiKeyCreatedResponse(
        id=api_key_record.id,
        principal_id=api_key_record.principal_id,
        name=api_key_record.name,
        prefix=api_key_record.prefix,
        api_key=raw_key,
        is_admin=api_key_record.is_admin,
        created_at=api_key_record.created_at,
    )


@router.post(
    "/api-keys/{key_id}/revoke",
    response_model=ApiKeyResponse,
    summary="Revoke an existing API key (Admin only)",
)
def revoke_api_key(
    key_id: str,
    admin_key: ApiKey = Depends(get_current_admin_key),
    db: Session = Depends(get_db),
):
    service = AuthService(db)
    revoked_record = service.revoke_api_key(key_id, admin_principal_id=admin_key.principal_id)
    return ApiKeyResponse.model_validate(revoked_record)


@router.get(
    "/audit-events",
    summary="View system audit trail (Admin only)",
)
def list_audit_events(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    admin_key: ApiKey = Depends(get_current_admin_key),
    db: Session = Depends(get_db),
):
    stmt = select(AuditEvent).order_by(AuditEvent.timestamp.desc()).offset(skip).limit(limit)
    events = list(db.scalars(stmt).all())
    return [
        {
            "id": event.id,
            "principal_id": event.principal_id,
            "action": event.action,
            "resource_id": event.resource_id,
            "details": event.details,
            "timestamp": event.timestamp,
        }
        for event in events
    ]
