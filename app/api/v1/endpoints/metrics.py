"""Prometheus metrics scrape endpoint."""

from fastapi import APIRouter, Response

from app.observability.metrics import get_latest_metrics

router = APIRouter(tags=["Metrics"])


@router.get(
    "/metrics",
    summary="Expose Prometheus operational metrics",
    response_class=Response,
)
def metrics() -> Response:
    content, content_type = get_latest_metrics()
    return Response(content=content, media_type=content_type)
