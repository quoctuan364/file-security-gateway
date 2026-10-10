"""Scan orchestration service handling lifecycle state transitions and quarantine migration."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import logger
from app.core.state_machine import ScanState, validate_transition
from app.models.audit import AuditEvent
from app.models.scan import ScanRecord
from app.scanner.base import BaseScanner
from app.scanner.clamav import ClamAVScanner
from app.storage.manager import StorageManager


class ScanService:
    def __init__(
        self,
        db: Session,
        storage_manager: StorageManager | None = None,
        scanner: BaseScanner | None = None,
    ):
        self.db = db
        self.storage = storage_manager or StorageManager()
        self.scanner = scanner or ClamAVScanner()

    def get_scan(self, scan_id: str, principal_id: str | None = None) -> ScanRecord | None:
        """Fetch scan record by ID, optionally enforcing principal ownership."""
        stmt = select(ScanRecord).where(ScanRecord.id == scan_id)
        if principal_id:
            stmt = stmt.where(ScanRecord.principal_id == principal_id)
        return self.db.scalars(stmt).first()

    def list_scans(
        self,
        principal_id: str | None = None,
        skip: int = 0,
        limit: int = 50,
    ) -> tuple[list[ScanRecord], int]:
        """List scan records with pagination and optional owner filtering."""
        base_stmt = select(ScanRecord)
        if principal_id:
            base_stmt = base_stmt.where(ScanRecord.principal_id == principal_id)

        # Count total
        count_stmt = select(ScanRecord.id)
        if principal_id:
            count_stmt = count_stmt.where(ScanRecord.principal_id == principal_id)
        total = len(list(self.db.scalars(count_stmt).all()))

        # Query items
        items_stmt = base_stmt.order_by(ScanRecord.created_at.desc()).offset(skip).limit(limit)
        items = list(self.db.scalars(items_stmt).all())
        return items, total

    def delete_scan(self, scan_id: str, principal_id: str) -> bool:
        """Delete scan record and physically unlink associated disk file."""
        scan = self.get_scan(scan_id, principal_id=principal_id)
        if not scan:
            return False

        # Physical file removal
        self.storage.delete_file(scan.storage_key, is_quarantined=scan.is_quarantined)

        # Audit event
        audit = AuditEvent(
            principal_id=principal_id,
            action="SCAN_DELETED",
            resource_id=scan_id,
            details=f"Scan record {scan_id} and storage key {scan.storage_key} deleted",
        )
        self.db.add(audit)
        self.db.delete(scan)
        self.db.commit()
        return True

    async def execute_scan(self, scan_id: str) -> ScanRecord:
        """
        Execute scan on disk file:
        - Transition: QUEUED -> SCANNING
        - Stream to ClamAV engine
        - Transition: SCANNING -> CLEAN / MALICIOUS / SUSPICIOUS / ERROR
        - Quarantine file if threat detected
        """
        stmt = select(ScanRecord).where(ScanRecord.id == scan_id)
        scan = self.db.scalars(stmt).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        # 1. State transition: QUEUED -> SCANNING
        validate_transition(scan.status, ScanState.SCANNING)
        scan.status = ScanState.SCANNING.value
        scan.updated_at = datetime.now(UTC)
        self.db.commit()

        # Locate file on disk
        target_file = Path(scan.storage_path)

        # 2. Invoke scanner engine
        try:
            verdict = await self.scanner.scan_file(target_file)
        except Exception as exc:
            logger.error("Unexpected error during scanner invocation: %s", exc)
            validate_transition(scan.status, ScanState.ERROR)
            scan.status = ScanState.ERROR.value
            scan.error_message = f"Scanner failed unexpectedly: {exc} (Fail-Closed)"
            scan.updated_at = datetime.now(UTC)
            self.db.commit()
            return scan

        scan.scanner_engine = verdict.engine_name
        scan.scan_duration_ms = verdict.duration_ms

        now = datetime.now(UTC)
        scan.updated_at = now

        # 3. Handle verdict state transition & quarantine
        if verdict.status == ScanState.CLEAN:
            validate_transition(scan.status, ScanState.CLEAN)
            scan.status = ScanState.CLEAN.value
            scan.retention_expires_at = now + timedelta(hours=settings.CLEAN_FILE_RETENTION_HOURS)

        elif verdict.status in {ScanState.MALICIOUS, ScanState.SUSPICIOUS}:
            validate_transition(scan.status, verdict.status)
            scan.status = verdict.status.value
            scan.detection_name = verdict.detection_name
            # Atomically isolate into quarantine vault
            quarantined_path = self.storage.move_to_quarantine(target_file, scan.storage_key)
            scan.storage_path = str(quarantined_path)
            scan.is_quarantined = True
            scan.retention_expires_at = now + timedelta(hours=settings.QUARANTINE_RETENTION_HOURS)

            # Audit threat event
            audit = AuditEvent(
                principal_id=scan.principal_id,
                action="MALWARE_DETECTED",
                resource_id=scan.id,
                details=f"Threat '{verdict.detection_name}' found. Quarantined to {scan.storage_key}",
            )
            self.db.add(audit)

        else:
            # Error or indeterminate state (Fail-Closed)
            validate_transition(scan.status, ScanState.ERROR)
            scan.status = ScanState.ERROR.value
            scan.error_message = verdict.error_message or "Scan ended in indeterminate error"
            scan.retention_expires_at = now + timedelta(hours=settings.FAILED_FILE_RETENTION_HOURS)

        self.db.commit()
        self.db.refresh(scan)

        logger.info(
            "Scan completed",
            extra={
                "scan_id": scan.id,
                "status": scan.status,
                "detection_name": scan.detection_name,
                "duration_ms": scan.scan_duration_ms,
            },
        )
        return scan
