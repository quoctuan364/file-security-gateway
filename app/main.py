"""Main FastAPI application entry point with security middleware and lifecycle management."""

import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_v1_router, health_router, metrics_router
from app.auth.service import AuthService
from app.core.config import settings
from app.core.errors import GatewayError
from app.core.logging import logger, setup_logging
from app.database import Base, SessionLocal, engine
from app.schemas.common import ErrorResponse


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifecycle: startup initialization and graceful shutdown."""
    # 1. Initialize logging
    setup_logging()
    logger.info("Starting %s v%s", settings.PROJECT_NAME, settings.VERSION)

    # 2. Ensure directories exist with safe permissions
    settings.setup_directories()

    # 3. Initialize database tables if not created
    Base.metadata.create_all(bind=engine)

    # 4. Bootstrap default developer key if database is completely empty
    db = SessionLocal()
    try:
        from sqlalchemy import select

        from app.models.api_key import ApiKey

        existing_key = db.scalars(select(ApiKey.id)).first()
        if not existing_key and settings.ENVIRONMENT == "development":
            auth_service = AuthService(db)
            _, raw_key = auth_service.create_api_key(
                principal_id="dev-admin",
                name="Initial Development Admin Key",
                is_admin=True,
            )
            logger.warning(
                "DEVELOPMENT BOOTSTRAP: Created initial dev admin key: %s",
                raw_key,
            )
    finally:
        db.close()

    yield

    logger.info("Shutting down %s", settings.PROJECT_NAME)


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Privacy-First File Security Gateway with ClamAV isolation and fail-closed architecture.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS Policy - restricted by default
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.DEBUG else ["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_and_correlation_middleware(request: Request, call_next):
    """Enforce strict defensive security headers and request correlation IDs."""
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.request_id = request_id

    response = await call_next(request)

    # Security headers
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"

    # Strip default server fingerprint
    if "server" in response.headers:
        del response.headers["server"]

    return response


@app.exception_handler(GatewayError)
async def gateway_error_handler(request: Request, exc: GatewayError):
    """Handle domain errors with structured response schema."""
    request_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content=ErrorResponse(
            detail=exc.message,
            code=exc.code,
            request_id=request_id,
        ).model_dump(mode="json"),
    )


# Mount versioned routers
app.include_router(api_v1_router, prefix="/api/v1")
app.include_router(health_router)
app.include_router(metrics_router)
