"""Security tests for Authentication and IDOR (Insecure Direct Object Reference) prevention."""

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from app.auth.service import AuthService
from app.database import get_db
from app.main import app
from app.models.scan import ScanRecord
from app.storage.manager import StorageManager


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
def auth_keys(db_session: Session):
    auth_service = AuthService(db_session)
    user_a, key_a = auth_service.create_api_key("tenant-alpha", "Alpha Key", is_admin=False)
    user_b, key_b = auth_service.create_api_key("tenant-bravo", "Bravo Key", is_admin=False)
    admin_user, admin_key = auth_service.create_api_key("admin-user", "Admin Key", is_admin=True)

    # Revoked key
    revoked_user, revoked_key = auth_service.create_api_key("revoked-user", "Revoked Key", is_admin=False)
    auth_service.revoke_api_key(revoked_user.id, admin_principal_id="admin-user")

    return {
        "key_a": key_a,
        "key_b": key_b,
        "admin_key": admin_key,
        "revoked_key": revoked_key,
        "user_a_id": "tenant-alpha",
        "user_b_id": "tenant-bravo",
    }


async def test_auth_missing_api_key(test_client: AsyncClient):
    """Verify requests without X-API-Key header are rejected with 401."""
    resp = await test_client.get("/api/v1/scans")
    assert resp.status_code == 401
    assert "Missing required X-API-Key" in resp.json()["detail"]


async def test_auth_invalid_api_key(test_client: AsyncClient):
    """Verify requests with forged X-API-Key header are rejected with 401."""
    resp = await test_client.get("/api/v1/scans", headers={"X-API-Key": "fsg_forged_key_12345"})
    assert resp.status_code == 401


async def test_auth_revoked_api_key(test_client: AsyncClient, auth_keys: dict):
    """Verify revoked API keys cannot access endpoints."""
    resp = await test_client.get("/api/v1/scans", headers={"X-API-Key": auth_keys["revoked_key"]})
    assert resp.status_code == 401
    assert "revoked" in resp.json()["detail"].lower()


async def test_idor_cross_user_isolation(test_client: AsyncClient, auth_keys: dict, db_session: Session):
    """Verify User B cannot access or delete User A's scan (IDOR defense)."""
    storage = StorageManager()
    storage_key = storage.generate_storage_key()

    # Create scan directly owned by User A (tenant-alpha)
    scan_a = ScanRecord(
        principal_id="tenant-alpha",
        status="CLEAN",
        sanitized_filename="alpha_confidential.pdf",
        storage_key=storage_key,
        storage_path="dummy_path",
        file_size_bytes=100,
        mime_type="application/pdf",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    db_session.add(scan_a)
    db_session.commit()
    db_session.refresh(scan_a)

    # 1. User A can retrieve their own scan
    resp_a = await test_client.get(
        f"/api/v1/scans/{scan_a.id}",
        headers={"X-API-Key": auth_keys["key_a"]},
    )
    assert resp_a.status_code == 200
    assert resp_a.json()["id"] == scan_a.id

    # 2. User B attempts to access User A's scan -> 404 (IDOR prevented)
    resp_b = await test_client.get(
        f"/api/v1/scans/{scan_a.id}",
        headers={"X-API-Key": auth_keys["key_b"]},
    )
    assert resp_b.status_code == 404

    # 3. User B attempts to delete User A's scan -> 404
    del_b = await test_client.delete(
        f"/api/v1/scans/{scan_a.id}",
        headers={"X-API-Key": auth_keys["key_b"]},
    )
    assert del_b.status_code == 404

    # 4. Admin CAN retrieve User A's scan
    resp_admin = await test_client.get(
        f"/api/v1/scans/{scan_a.id}",
        headers={"X-API-Key": auth_keys["admin_key"]},
    )
    assert resp_admin.status_code == 200
    assert resp_admin.json()["id"] == scan_a.id
