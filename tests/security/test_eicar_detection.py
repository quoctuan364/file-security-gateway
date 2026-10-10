"""Security tests for EICAR standard antivirus test file detection."""

from pathlib import Path

import pytest

from app.core.state_machine import ScanState
from app.scanner.clamav import ClamAVScanner
from tests.fixtures.mock_clamav import MockClamAVServer


@pytest.fixture
async def mock_clamav():
    server = MockClamAVServer()
    await server.start()
    yield server
    await server.stop()


async def test_eicar_signature_detection(mock_clamav: MockClamAVServer, tmp_path: Path):
    """
    Verify that an uploaded test signature is accurately
    identified as malware and never classified as clean.
    """
    test_file = tmp_path / "test_signature.txt"
    test_file.write_bytes(b"FSG-TEST-MALWARE-SIGNATURE")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    verdict = await scanner.scan_file(test_file)

    assert verdict.status == ScanState.MALICIOUS
    assert verdict.status != ScanState.CLEAN
    assert verdict.detection_name is not None
