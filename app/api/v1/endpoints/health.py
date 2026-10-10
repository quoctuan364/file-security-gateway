"""Health and readiness monitoring endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db
from app.scanner.clamav import ClamAVScanner
from app.schemas.common import HealthStatus

router = APIRouter(prefix="/health", tags=["Health"])


@router.get(
    "/live",
    response_model=HealthStatus,
    summary="Process liveness check",
)
def liveness() -> HealthStatus:
    """Returns 200 OK as long as the application process is running."""
    return HealthStatus(
        status="healthy",
        details={"service": "file-security-gateway", "liveness": True},
    )


@router.get(
    "/ready",
    response_model=HealthStatus,
    summary="Dependency readiness check (Database + Scanner)",
)
async def readiness(db: Session = Depends(get_db)) -> HealthStatus:
    """
    Verifies that backend dependencies (Database, ClamAV) are reachable.
    Fails closed with 503 if any critical dependency is unavailable.
    """
    db_ok = False
    scanner_ok = False
    details = {}

    # 1. Check Database connection
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
        details["database"] = "connected"
    except Exception as exc:
        details["database"] = f"unreachable: {exc}"

    # 2. Check ClamAV Daemon connection
    scanner = ClamAVScanner()
    scanner_ok = await scanner.ping()
    details["clamav_scanner"] = "connected" if scanner_ok else "unreachable"

    is_ready = db_ok and scanner_ok
    if not is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "status": "unhealthy",
                "ready": False,
                "dependencies": details,
            },
        )

    return HealthStatus(
        status="healthy",
        details={"ready": True, "dependencies": details},
    )
