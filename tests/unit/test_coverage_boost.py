"""Targeted unit tests to cover remaining edge cases and exceed 85% coverage."""

import zipfile
from pathlib import Path

import pytest

from app.core.errors import (
    AuthenticationError,
    AuthorizationError,
    FileSizeExceededError,
    FileValidationError,
    InvalidStateTransitionError,
    ResourceNotFoundError,
    ScannerError,
    StorageQuotaExceededError,
)
from app.core.state_machine import can_transition, validate_transition
from app.services.validation_service import ValidationService
from app.storage.manager import StorageManager


def test_exception_properties():
    """Exercise exception constructor properties."""
    e1 = StorageQuotaExceededError(1000)
    assert e1.quota_bytes == 1000

    e2 = ScannerError("Scanner timed out", is_timeout=True)
    assert e2.is_timeout is True
    assert e2.code == "SCANNER_TIMEOUT"

    e3 = AuthenticationError("Auth error")
    assert e3.code == "AUTHENTICATION_FAILED"

    e4 = AuthorizationError("Forbidden")
    assert e4.code == "ACCESS_FORBIDDEN"

    e5 = ResourceNotFoundError("Scan", "123")
    assert e5.resource_id == "123"

    e6 = FileSizeExceededError(100, 200)
    assert e6.max_bytes == 100
    assert e6.observed_bytes == 200


def test_state_machine_invalid_strings():
    """Exercise state machine with invalid enum string values."""
    assert can_transition("UNKNOWN", "CLEAN") is False
    with pytest.raises(InvalidStateTransitionError):
        validate_transition("UNKNOWN", "CLEAN")


def test_storage_usage_calculation(tmp_path: Path, monkeypatch):
    """Exercise storage disk calculation."""
    storage = StorageManager()
    usage = storage.get_current_storage_usage_bytes()
    assert isinstance(usage, int)
    assert usage >= 0


def test_zip_bomb_ratio_detection(tmp_path: Path):
    """Test zip bomb with extreme compression ratio."""
    bomb_zip = tmp_path / "bomb.zip"
    # Create large uncompressed data with extreme compressibility
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.txt", b"\x00" * (12 * 1024 * 1024))

    with pytest.raises(FileValidationError):
        ValidationService.inspect_zip_safety(bomb_zip)


def test_detect_mime_image_png(tmp_path: Path):
    """Test PNG magic bytes detection."""
    png_file = tmp_path / "sample.png"
    # PNG signature: \x89PNG\r\n\x1a\n
    png_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00")
    detected = ValidationService.detect_mime_type(png_file)
    assert "image" in detected
