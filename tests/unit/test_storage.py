"""Unit tests for StorageManager."""

import io
from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.errors import FileSizeExceededError, GatewayError
from app.storage.manager import StorageManager


def test_stream_to_temp_file_success(test_settings: Settings, monkeypatch):
    monkeypatch.setattr("app.storage.manager.settings", test_settings)
    storage = StorageManager()

    content = b"Safe test file payload for scanning"
    stream = io.BytesIO(content)

    temp_path, bytes_written, sha256_hex = storage.stream_to_temp_file(stream)

    assert temp_path.exists()
    assert bytes_written == len(content)
    assert len(sha256_hex) == 64

    # Cleanup
    temp_path.unlink()


def test_stream_to_temp_file_size_exceeded(test_settings: Settings, monkeypatch):
    monkeypatch.setattr("app.storage.manager.settings", test_settings)
    storage = StorageManager()

    payload = b"X" * 1024
    stream = io.BytesIO(payload)

    # Limit to 500 bytes
    with pytest.raises(FileSizeExceededError):
        storage.stream_to_temp_file(stream, max_bytes=500)


def test_commit_to_storage_and_quarantine(test_settings: Settings, monkeypatch):
    monkeypatch.setattr("app.storage.manager.settings", test_settings)
    storage = StorageManager()

    stream = io.BytesIO(b"Data content")
    temp_path, _, _ = storage.stream_to_temp_file(stream)

    storage_key = storage.generate_storage_key()

    # Commit to storage
    stored_path = storage.commit_to_storage(temp_path, storage_key)
    assert stored_path.exists()
    assert not temp_path.exists()

    # Move to quarantine
    quarantined_path = storage.move_to_quarantine(stored_path, storage_key)
    assert quarantined_path.exists()
    assert not stored_path.exists()
    assert storage.quarantine_dir in quarantined_path.parents

    # Delete from quarantine
    assert storage.delete_file(storage_key, is_quarantined=True) is True
    assert not quarantined_path.exists()


def test_path_traversal_detection(test_settings: Settings, monkeypatch):
    monkeypatch.setattr("app.storage.manager.settings", test_settings)
    storage = StorageManager()

    # Target outside allowed root
    evil_path = (
        Path("/etc/passwd")
        if not test_settings.BASE_DIR.as_posix().startswith("C:")
        else Path("C:/Windows/System32/calc.exe")
    )
    with pytest.raises(GatewayError) as exc:
        storage._assert_path_confined(evil_path, test_settings.STORAGE_BASE_DIR)

    assert exc.value.code == "PATH_TRAVERSAL"
