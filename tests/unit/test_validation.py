"""Unit tests for ValidationService."""

import zipfile
from pathlib import Path

import pytest

from app.core.errors import FileValidationError
from app.services.validation_service import ValidationService


def test_sanitize_filename_traversal():
    """Verify path traversal sequences are completely stripped from filenames."""
    dirty_names = [
        "../../etc/passwd",
        "..\\..\\windows\\system32\\calc.exe",
        "nested/dir/test.pdf",
        "%2e%2e%2fsecret.txt",
    ]
    for dirty in dirty_names:
        clean = ValidationService.sanitize_filename(dirty)
        assert "/" not in clean
        assert "\\" not in clean
        assert ".." not in clean


def test_sanitize_filename_null_bytes_and_unprintable():
    """Verify null bytes and control chars are removed."""
    dirty = "malicious\0file\x01\x1f.pdf"
    clean = ValidationService.sanitize_filename(dirty)
    assert "\0" not in clean
    assert clean == "maliciousfile.pdf"


def test_sanitize_empty_filename():
    """Verify empty or whitespace filename defaults to safe name."""
    assert ValidationService.sanitize_filename("") == "unnamed_upload.bin"
    assert ValidationService.sanitize_filename("   ") == "unnamed_upload.bin"
    assert ValidationService.sanitize_filename(None) == "unnamed_upload.bin"


def test_detect_mime_type_plain_text(tmp_path: Path):
    """Verify detection of plain text content."""
    txt_file = tmp_path / "hello.txt"
    txt_file.write_text("Hello security world!", encoding="utf-8")

    mime = ValidationService.detect_mime_type(txt_file)
    assert mime in {"text/plain"}


def test_detect_mime_type_json(tmp_path: Path):
    """Verify detection of json content."""
    json_file = tmp_path / "data.json"
    json_file.write_text('{"key": "value"}', encoding="utf-8")

    mime = ValidationService.detect_mime_type(json_file)
    assert mime == "application/json"


def test_validate_file_disallowed_executable(tmp_path: Path):
    """Verify .exe extension is unconditionally rejected."""
    exe_file = tmp_path / "test.exe"
    exe_file.write_bytes(b"MZ\x90\x00Dummy executable")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.validate_file(exe_file, "test.exe")

    assert exc.value.reason in {"DISALLOWED_EXTENSION", "UNSUPPORTED_EXTENSION"}


def test_validate_file_double_extension(tmp_path: Path):
    """Verify double extension tricks (e.g. document.pdf.exe) are rejected."""
    sample = tmp_path / "sample.pdf.exe"
    sample.write_bytes(b"fake binary")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.validate_file(sample, "sample.pdf.exe")

    assert "extension" in exc.value.reason.lower()


def test_zip_safety_traversal_detection(tmp_path: Path):
    """Verify zip archives with traversal filenames are rejected."""
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../../evil.sh", "echo pwned")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.inspect_zip_safety(zip_path)

    assert exc.value.reason == "ARCHIVE_PATH_TRAVERSAL"


def test_zip_safety_corrupted_file(tmp_path: Path):
    """Verify corrupted zip files raise FileValidationError."""
    corrupted_zip = tmp_path / "corrupted.zip"
    corrupted_zip.write_bytes(b"PK\x03\x04not a valid zip central directory")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.inspect_zip_safety(corrupted_zip)

    assert exc.value.reason == "CORRUPTED_ARCHIVE"


def test_zip_safety_excessive_entries(tmp_path: Path):
    """Verify archives exceeding max entry limit are rejected."""
    excessive_zip = tmp_path / "many_files.zip"
    with zipfile.ZipFile(excessive_zip, "w") as zf:
        for i in range(1005):
            zf.writestr(f"file_{i}.txt", "dummy content")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.inspect_zip_safety(excessive_zip)

    assert exc.value.reason == "ARCHIVE_EXCESSIVE_ENTRIES"


def test_validate_file_unsupported_extension(tmp_path: Path):
    """Verify arbitrary unsupported extensions like .xyz are rejected."""
    sample = tmp_path / "data.xyz"
    sample.write_bytes(b"random content")

    with pytest.raises(FileValidationError) as exc:
        ValidationService.validate_file(sample, "data.xyz")

    assert exc.value.reason == "UNSUPPORTED_EXTENSION"
