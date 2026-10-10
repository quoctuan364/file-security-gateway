"""Security tests for Abuse Controls and Concurrent Processing."""

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth.service import AuthService
from app.core.config import Settings
from app.database import Base, get_db
from app.main import app


@pytest.fixture
def test_client(test_settings: Settings):
    engine = create_engine(
        test_settings.DATABASE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    client = AsyncClient(transport=transport, base_url="http://test")
    yield client
    app.dependency_overrides.clear()


@pytest.fixture
def api_key(test_settings: Settings):
    engine = create_engine(
        test_settings.DATABASE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = TestingSession()
    try:
        auth_service = AuthService(db)
        _, raw_key = auth_service.create_api_key("stress-user", "Stress Key", is_admin=False)
        return raw_key
    finally:
        db.close()


async def test_concurrent_upload_flood(test_client: AsyncClient, api_key: str):
    """
    Submit multiple simultaneous file uploads concurrently.
    Verify all requests receive valid 201 responses with isolated UUID storage keys,
    with no race conditions, storage overwrites, or crashes.
    """

    async def upload_task(index: int):
        payload = f"Concurrent test payload #{index}\n".encode()
        files = {"file": (f"test_doc_{index}.txt", payload, "text/plain")}
        return await test_client.post(
            "/api/v1/scans",
            headers={"X-API-Key": api_key},
            files=files,
        )

    # Launch 6 simultaneous requests
    responses = await asyncio.gather(*(upload_task(i) for i in range(6)))

    storage_ids = set()
    for resp in responses:
        assert resp.status_code == 201
        data = resp.json()
        assert data["id"] not in storage_ids
        storage_ids.add(data["id"])

    assert len(storage_ids) == 6
