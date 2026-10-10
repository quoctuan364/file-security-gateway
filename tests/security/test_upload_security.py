"""Security tests for Upload protections (Oversized payload, filename manipulation, path traversal)."""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from app.auth.service import AuthService
from app.core.config import settings
from app.database import get_db
from app.main import app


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
def api_key(db_session: Session):
    auth_service = AuthService(db_session)
    _, raw_key = auth_service.create_api_key("tester", "Test Key", is_admin=False)
    return raw_key


async def test_upload_path_traversal_sanitized(test_client: AsyncClient, api_key: str):
    """Verify that uploading with a path traversal filename safely sanitizes the name."""
    files = {"file": ("../../../../etc/evil.txt", b"Safe text payload", "text/plain")}
    resp = await test_client.post(
        "/api/v1/scans",
        headers={"X-API-Key": api_key},
        files=files,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert ".." not in data["sanitized_filename"]
    assert "/" not in data["sanitized_filename"]
    assert "\\" not in data["sanitized_filename"]
    assert data["sanitized_filename"] == "evil.txt"


async def test_upload_oversized_file_rejected(test_client: AsyncClient, api_key: str, monkeypatch):
    """Verify oversized payloads exceed limit and receive 413."""
    # Temporarily set max size to 100 bytes for testing
    monkeypatch.setattr(settings, "MAX_FILE_SIZE_BYTES", 100)

    large_payload = b"A" * 500
    files = {"file": ("big.txt", large_payload, "text/plain")}
    resp = await test_client.post(
        "/api/v1/scans",
        headers={"X-API-Key": api_key},
        files=files,
    )
    assert resp.status_code == 413
    assert "exceeds" in resp.json()["detail"].lower()
