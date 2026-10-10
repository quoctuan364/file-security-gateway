"""Aggregate API v1 router."""

from fastapi import APIRouter

from app.api.v1.endpoints import admin, health, metrics, scans

api_v1_router = APIRouter()

# Scans endpoints: /api/v1/scans
api_v1_router.include_router(scans.router)

# Admin endpoints: /api/v1/admin
api_v1_router.include_router(admin.router)

# Health endpoints: /health/live, /health/ready
health_router = APIRouter()
health_router.include_router(health.router)

# Metrics endpoint: /metrics
metrics_router = APIRouter()
metrics_router.include_router(metrics.router)
