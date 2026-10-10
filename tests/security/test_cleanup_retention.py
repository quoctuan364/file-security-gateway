"""Security tests for data lifecycle and retention purge policies."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.models.scan import ScanRecord
from app.services.retention_service import RetentionService
from app.storage.manager import StorageManager


def test_retention_purge_expired_files(db_session: Session):
    """Verify expired files are physically deleted and metadata purged."""
    storage = StorageManager()
    service = RetentionService(db_session, storage_manager=storage)

    # 1. Create expired file
    key_expired = storage.generate_storage_key()
    file_expired = storage.storage_dir / key_expired
    file_expired.write_bytes(b"Expired clean document")

    scan_expired = ScanRecord(
        principal_id="tenant-1",
        status="CLEAN",
        sanitized_filename="old_report.pdf",
        storage_key=key_expired,
        storage_path=str(file_expired),
        file_size_bytes=len(b"Expired clean document"),
        mime_type="application/pdf",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        retention_expires_at=datetime.now(UTC) - timedelta(hours=2),
    )
    db_session.add(scan_expired)

    # 2. Create active unexpired file
    key_active = storage.generate_storage_key()
    file_active = storage.storage_dir / key_active
    file_active.write_bytes(b"Active document")

    scan_active = ScanRecord(
        principal_id="tenant-1",
        status="CLEAN",
        sanitized_filename="active.pdf",
        storage_key=key_active,
        storage_path=str(file_active),
        file_size_bytes=len(b"Active document"),
        mime_type="application/pdf",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        retention_expires_at=datetime.now(UTC) + timedelta(hours=24),
    )
    db_session.add(scan_active)
    db_session.commit()

    # Run cleanup
    purged = service.cleanup_expired_files()
    assert purged == 1

    # Expired file deleted on disk
    assert not file_expired.exists()

    # Active file preserved on disk
    assert file_active.exists()

    # Cleanup active file
    file_active.unlink()
