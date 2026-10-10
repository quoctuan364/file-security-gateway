"""Integration tests for ClamAV TCP protocol and verdict parsing."""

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


async def test_clamav_ping_healthy(mock_clamav: MockClamAVServer):
    """Verify ping returns True when daemon responds with PONG."""
    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    assert await scanner.ping() is True


async def test_clamav_scan_clean_file(mock_clamav: MockClamAVServer, tmp_path: Path):
    """Verify clean file produces ScanState.CLEAN."""
    clean_file = tmp_path / "document.pdf"
    clean_file.write_bytes(b"%PDF-1.4 Clean business report")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    verdict = await scanner.scan_file(clean_file)

    assert verdict.status == ScanState.CLEAN
    assert verdict.detection_name is None
    assert "OK" in verdict.raw_output


async def test_clamav_scan_eicar_malicious(mock_clamav: MockClamAVServer, tmp_path: Path):
    """Verify malware signature is detected and flagged as MALICIOUS."""
    eicar_file = tmp_path / "threat_signature.txt"
    eicar_file.write_bytes(b"FSG-TEST-MALWARE-SIGNATURE")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    verdict = await scanner.scan_file(eicar_file)

    assert verdict.status == ScanState.MALICIOUS
    assert verdict.detection_name is not None


async def test_clamav_daemon_error(mock_clamav: MockClamAVServer, tmp_path: Path):
    """Verify scanner engine crash or ERROR line resolves strictly to ScanState.ERROR."""
    mock_clamav.simulate_error = True

    test_file = tmp_path / "test.txt"
    test_file.write_bytes(b"Sample payload")

    scanner = ClamAVScanner(host=mock_clamav.host, port=mock_clamav.port, timeout=2.0)
    verdict = await scanner.scan_file(test_file)

    assert verdict.status == ScanState.ERROR
    assert verdict.error_message is not None
