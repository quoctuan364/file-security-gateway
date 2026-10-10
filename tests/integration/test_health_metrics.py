"""Integration tests for Health and Metrics endpoints."""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database import get_db
from app.main import app
from tests.fixtures.mock_clamav import MockClamAVServer


@pytest.fixture
def test_client(db_session: Session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    client = AsyncClient(transport=transport, base_url="http://test")
    yield client
    app.dependency_overrides.clear()


@pytest.fixture
async def mock_clamav():
    server = MockClamAVServer()
    await server.start()
    yield server
    await server.stop()


async def test_health_live(test_client: AsyncClient):
    """Verify /health/live always reports healthy when process is active."""
    resp = await test_client.get("/health/live")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"


async def test_health_ready_healthy(
    test_client: AsyncClient,
    mock_clamav: MockClamAVServer,
    monkeypatch,
):
    """Verify /health/ready reports 200 when DB and ClamAV are connected."""
    monkeypatch.setattr(settings, "CLAMAV_HOST", mock_clamav.host)
    monkeypatch.setattr(settings, "CLAMAV_PORT", mock_clamav.port)

    resp = await test_client.get("/health/ready")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["details"]["ready"] is True


async def test_health_ready_unhealthy_when_scanner_down(test_client: AsyncClient, monkeypatch):
    """Verify /health/ready returns 503 when ClamAV is offline (Fail-Closed)."""
    monkeypatch.setattr(settings, "CLAMAV_PORT", 59998)

    resp = await test_client.get("/health/ready")
    assert resp.status_code == 503
    data = resp.json()["detail"]
    assert data["ready"] is False
    assert "unreachable" in data["dependencies"]["clamav_scanner"]


async def test_prometheus_metrics_endpoint(test_client: AsyncClient):
    """Verify /metrics returns Prometheus formatted exposition output."""
    resp = await test_client.get("/metrics")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    assert "fsg_uploads_total" in resp.text
