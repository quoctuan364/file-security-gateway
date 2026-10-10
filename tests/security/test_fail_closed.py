"""Security tests verifying FAIL-CLOSED guarantees across scanner failure modes."""

from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.state_machine import ScanState
from app.models.scan import ScanRecord
from app.scanner.clamav import ClamAVScanner
from app.services.scan_service import ScanService
from app.storage.manager import StorageManager
from tests.fixtures.mock_clamav import MockClamAVServer


@pytest.fixture
async def mock_clamav():
    server = MockClamAVServer()
    await server.start()
    yield server
    await server.stop()


async def test_fail_closed_on_connection_refused(tmp_path: Path):
    """
    When ClamAV daemon is unreachable (port closed / container down),
    the scanner must strictly return ScanState.ERROR. NEVER ScanState.CLEAN.
    """
    dummy_file = tmp_path / "check.pdf"
    dummy_file.write_bytes(b"%PDF-1.4 Data")

    # Connect to unused port
    scanner = ClamAVScanner(host="127.0.0.1", port=59999, timeout=0.5)
    verdict = await scanner.scan_file(dummy_file)

    assert verdict.status == ScanState.ERROR
    assert verdict.status != ScanState.CLEAN
    assert "fail-closed applied" in verdict.error_message


async def test_fail_closed_on_timeout(mock_clamav: MockClamAVServer, tmp_path: Path):
    """
    When ClamAV daemon hangs or freezes exceeding timeout,
    the scanner must strictly return ScanState.ERROR. NEVER ScanState.CLEAN.
    """
    mock_clamav.simulate_timeout = True

    dummy_file = tmp_path / "check.pdf"
    dummy_file.write_bytes(b"%PDF-1.4 Large document payload")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=0.5)
    verdict = await scanner.scan_file(dummy_file)

    assert verdict.status == ScanState.ERROR
    assert verdict.status != ScanState.CLEAN
    assert "timed out" in verdict.error_message.lower()


async def test_fail_closed_on_premature_disconnect(mock_clamav: MockClamAVServer, tmp_path: Path):
    """
    When ClamAV daemon drops connection unexpectedly,
    verdict must be ScanState.ERROR.
    """
    mock_clamav.simulate_disconnect = True

    dummy_file = tmp_path / "check.pdf"
    dummy_file.write_bytes(b"%PDF-1.4 Data")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=0.5)
    verdict = await scanner.scan_file(dummy_file)

    assert verdict.status == ScanState.ERROR
    assert verdict.status != ScanState.CLEAN


async def test_fail_closed_end_to_end_service(
    mock_clamav: MockClamAVServer,
    db_session: Session,
    tmp_path: Path,
):
    """
    Verify ScanService persists ScanState.ERROR in database when scanner engine fails.
    """
    mock_clamav.simulate_timeout = True

    storage = StorageManager()
    storage_key = storage.generate_storage_key()

    test_file = storage.storage_dir / storage_key
    test_file.write_bytes(b"%PDF-1.4 Unverified file")

    scan = ScanRecord(
        principal_id="test-tenant",
        status=ScanState.QUEUED.value,
        sanitized_filename="unverified.pdf",
        storage_key=storage_key,
        storage_path=str(test_file),
        file_size_bytes=100,
        mime_type="application/pdf",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    # Scanner configured with mock daemon that times out
    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=0.5)
    service = ScanService(db_session, storage_manager=storage, scanner=scanner)

    updated_scan = await service.execute_scan(scan.id)

    assert updated_scan.status == ScanState.ERROR.value
    assert updated_scan.status != ScanState.CLEAN.value
    assert updated_scan.error_message is not None
