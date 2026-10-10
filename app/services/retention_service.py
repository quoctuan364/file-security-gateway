"""Data lifecycle and retention cleanup service."""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import logger
from app.models.audit import AuditEvent
from app.models.scan import ScanRecord
from app.storage.manager import StorageManager


class RetentionService:
    def __init__(self, db: Session, storage_manager: StorageManager | None = None):
        self.db = db
        self.storage = storage_manager or StorageManager()

    def cleanup_expired_files(self) -> int:
        """
        Identify files whose retention window has elapsed and delete them safely.
        Returns the number of files purged.
        """
        now = datetime.now(UTC)
        stmt = (
            select(ScanRecord)
            .where(ScanRecord.retention_expires_at.is_not(None))
            .where(ScanRecord.retention_expires_at <= now)
        )
        expired_scans = list(self.db.scalars(stmt).all())
        purged_count = 0

        for scan in expired_scans:
            # Physical file deletion
            deleted = self.storage.delete_file(
                scan.storage_key,
                is_quarantined=scan.is_quarantined,
            )
            if deleted:
                purged_count += 1

            audit = AuditEvent(
                principal_id=scan.principal_id,
                action="RETENTION_PURGE",
                resource_id=scan.id,
                details=f"Purged expired file with storage key {scan.storage_key} (Status was {scan.status})",
            )
            self.db.add(audit)
            # Remove metadata record
            self.db.delete(scan)

        if purged_count > 0:
            self.db.commit()
            logger.info("Retention cleanup completed: %d files purged", purged_count)

        return purged_count
