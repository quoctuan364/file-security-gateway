"""Security tests for MIME type spoofing and polyglot deception."""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from app.auth.service import AuthService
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


async def test_mime_spoofing_executable_as_png(test_client: AsyncClient, api_key: str):
    """
    Attacker claims file is 'photo.png' with 'image/png' Content-Type,
    but payload has Windows PE executable header ('MZ\x90\x00...').
    Gateway must reject with 422 Unprocessable Entity.
    """
    fake_png = b"MZ\x90\x00" + b"\x00" * 200  # DOS/PE executable header
    files = {"file": ("innocent_photo.png", fake_png, "image/png")}

    resp = await test_client.post(
        "/api/v1/scans",
        headers={"X-API-Key": api_key},
        files=files,
    )
    assert resp.status_code == 422
    assert "mismatch" in resp.json()["detail"].lower() or "disallowed" in resp.json()["detail"].lower()


async def test_disallowed_shell_script(test_client: AsyncClient, api_key: str):
    """Verify shell script extension (.sh) is rejected by allowlist."""
    sh_content = b"#!/bin/bash\necho compromised\n"
    files = {"file": ("payload.sh", sh_content, "application/x-sh")}

    resp = await test_client.post(
        "/api/v1/scans",
        headers={"X-API-Key": api_key},
        files=files,
    )
    assert resp.status_code == 422
    assert "prohibited" in resp.json()["detail"].lower() or "not supported" in resp.json()["detail"].lower()
