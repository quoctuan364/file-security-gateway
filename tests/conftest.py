"""Pytest fixtures for unit, integration, and security test suites."""

import shutil
import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.database import Base


@pytest.fixture(scope="session")
def test_temp_dir() -> Generator[Path, None, None]:
    """Provide an isolated temporary folder for filesystem tests."""
    temp_dir = Path(tempfile.mkdtemp(prefix="fsg_test_"))
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def test_settings(test_temp_dir: Path) -> Settings:
    """Provide isolated application settings for testing."""
    storage_dir = test_temp_dir / "storage"
    quarantine_dir = test_temp_dir / "quarantine"
    temp_upload_dir = test_temp_dir / "temp"

    storage_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    temp_upload_dir.mkdir(parents=True, exist_ok=True)

    test_db_path = test_temp_dir / "test.db"

    return Settings(
        ENVIRONMENT="testing",
        DEBUG=True,
        STORAGE_BASE_DIR=storage_dir,
        QUARANTINE_DIR=quarantine_dir,
        TEMP_UPLOAD_DIR=temp_upload_dir,
        DATABASE_URL=f"sqlite:///{test_db_path.as_posix()}",
        MAX_FILE_SIZE_BYTES=10 * 1024 * 1024,  # 10MB in test
        MAX_STORAGE_QUOTA_BYTES=50 * 1024 * 1024,  # 50MB in test
    )


@pytest.fixture
def db_session(test_settings: Settings) -> Generator[Session, None, None]:
    """Provide an isolated, freshly migrated database session for testing."""
    engine = create_engine(
        test_settings.DATABASE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
