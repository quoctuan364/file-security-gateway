"""Security tests for Quarantine isolation and non-executable containment."""

from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.state_machine import ScanState
from app.models.audit import AuditEvent
from app.models.scan import ScanRecord
from app.scanner.clamav import ClamAVScanner
from app.services.scan_service import ScanService
from app.storage.manager import StorageManager
from tests.fixtures.mock_clamav import MockClamAVServer


@pytest.fixture
async def mock_clamav():
    server = MockClamAVServer()
    server.simulate_malicious = True
    server.custom_threat_name = "Win.Trojan.Dropper-998"
    await server.start()
    yield server
    await server.stop()


async def test_quarantine_isolation_workflow(
    mock_clamav: MockClamAVServer,
    db_session: Session,
):
    """
    Verify malicious files are atomically migrated to Quarantine Vault,
    removed from regular storage, and logged to audit table.
    """
    storage = StorageManager()
    storage_key = storage.generate_storage_key()

    # Create dummy infected file in storage directory
    infected_storage_path = storage.storage_dir / storage_key
    infected_storage_path.write_bytes(b"Malicious payload bytes")

    scan = ScanRecord(
        principal_id="threat-victim",
        status=ScanState.QUEUED.value,
        sanitized_filename="invoice_malware.pdf",
        storage_key=storage_key,
        storage_path=str(infected_storage_path),
        file_size_bytes=23,
        mime_type="application/pdf",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    # Execute scan with malicious verdict
    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    service = ScanService(db_session, storage_manager=storage, scanner=scanner)

    updated_scan = await service.execute_scan(scan.id)

    # 1. Status updated to MALICIOUS
    assert updated_scan.status == ScanState.MALICIOUS.value
    assert updated_scan.detection_name == "Win.Trojan.Dropper-998"
    assert updated_scan.is_quarantined is True

    # 2. File removed from standard storage
    assert not infected_storage_path.exists()

    # 3. File exists in Quarantine Vault
    quarantined_file = storage.quarantine_dir / storage_key
    assert quarantined_file.exists()
    assert Path(updated_scan.storage_path) == quarantined_file

    # 4. Audit event recorded
    audit_stmt = select(AuditEvent).where(
        AuditEvent.resource_id == scan.id,
        AuditEvent.action == "MALWARE_DETECTED",
    )
    audit = db_session.scalars(audit_stmt).first()
    assert audit is not None
    assert "Win.Trojan.Dropper-998" in audit.details
