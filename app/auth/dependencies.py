"""FastAPI dependencies for API key authentication and authorization."""

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.auth.service import AuthService
from app.core.errors import AuthenticationError
from app.database import get_db
from app.models.api_key import ApiKey


def get_current_api_key(
    x_api_key: str | None = Header(None, alias="X-API-Key", description="API Key for authorization"),
    db: Session = Depends(get_db),
) -> ApiKey:
    """Enforce valid API Key in the X-API-Key request header."""
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required X-API-Key header",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    auth_service = AuthService(db)
    try:
        return auth_service.authenticate_key(x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "ApiKey"},
        ) from exc


def get_current_admin_key(
    current_key: ApiKey = Depends(get_current_api_key),
) -> ApiKey:
    """Enforce administrative privileges on protected routes."""
    if not current_key.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative privileges required for this action",
        )
    return current_key
