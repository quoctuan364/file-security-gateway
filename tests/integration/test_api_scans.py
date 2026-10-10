"""Integration tests for scans listing, deletion, and admin management endpoints."""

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
def keys(db_session: Session):
    auth_service = AuthService(db_session)
    _, user_key = auth_service.create_api_key("standard-user", "User Key", is_admin=False)
    _, admin_key = auth_service.create_api_key("admin-user", "Admin Key", is_admin=True)
    return {"user": user_key, "admin": admin_key}


async def test_list_scans_pagination(test_client: AsyncClient, keys: dict):
    """Test listing scans with skip and limit."""
    # Upload 2 files
    for i in range(2):
        files = {"file": (f"file_{i}.txt", b"Content text", "text/plain")}
        await test_client.post("/api/v1/scans", headers={"X-API-Key": keys["user"]}, files=files)

    resp = await test_client.get(
        "/api/v1/scans?skip=0&limit=10",
        headers={"X-API-Key": keys["user"]},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 2
    assert len(data["items"]) >= 2


async def test_delete_scan_success(test_client: AsyncClient, keys: dict):
    """Test deleting scan removes record."""
    files = {"file": ("delete_me.txt", b"Temporary data", "text/plain")}
    create_resp = await test_client.post(
        "/api/v1/scans",
        headers={"X-API-Key": keys["user"]},
        files=files,
    )
    scan_id = create_resp.json()["id"]

    del_resp = await test_client.delete(
        f"/api/v1/scans/{scan_id}",
        headers={"X-API-Key": keys["user"]},
    )
    assert del_resp.status_code == 204

    # Verify not found now
    get_resp = await test_client.get(
        f"/api/v1/scans/{scan_id}",
        headers={"X-API-Key": keys["user"]},
    )
    assert get_resp.status_code == 404


async def test_admin_api_key_provisioning(test_client: AsyncClient, keys: dict):
    """Test admin can provision new API keys."""
    payload = {
        "principal_id": "new-tenant",
        "name": "Integration Test Key",
        "is_admin": False,
    }
    resp = await test_client.post(
        "/api/v1/admin/api-keys",
        headers={"X-API-Key": keys["admin"]},
        json=payload,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["principal_id"] == "new-tenant"
    assert "api_key" in data
    assert data["api_key"].startswith("fsg_")

    # Revoke newly created key
    key_id = data["id"]
    revoke_resp = await test_client.post(
        f"/api/v1/admin/api-keys/{key_id}/revoke",
        headers={"X-API-Key": keys["admin"]},
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["is_active"] is False


async def test_non_admin_forbidden_on_admin_routes(test_client: AsyncClient, keys: dict):
    """Verify non-admin users receive 403 Forbidden on admin routes."""
    resp = await test_client.post(
        "/api/v1/admin/api-keys",
        headers={"X-API-Key": keys["user"]},
        json={"principal_id": "hacker", "name": "Fake", "is_admin": True},
    )
    assert resp.status_code == 403
    assert "Administrative privileges required" in resp.json()["detail"]


async def test_admin_audit_events_endpoint(test_client: AsyncClient, keys: dict):
    """Verify admin can inspect audit events."""
    resp = await test_client.get(
        "/api/v1/admin/audit-events",
        headers={"X-API-Key": keys["admin"]},
    )
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)
