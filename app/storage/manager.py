"""Secure storage manager handling streaming file writes, isolation, and quarantine."""

import hashlib
import os
import shutil
import uuid
from pathlib import Path
from typing import BinaryIO

from app.core.config import settings
from app.core.errors import (
    FileSizeExceededError,
    GatewayError,
    StorageQuotaExceededError,
)
from app.core.logging import logger


class StorageManager:
    def __init__(self):
        settings.setup_directories()
        self.storage_dir = settings.STORAGE_BASE_DIR.resolve()
        self.quarantine_dir = settings.QUARANTINE_DIR.resolve()
        self.temp_dir = settings.TEMP_UPLOAD_DIR.resolve()

    def generate_storage_key(self) -> str:
        """Generate a random cryptographic UUIDv4 storage identifier."""
        return str(uuid.uuid4())

    def _assert_path_confined(self, target_path: Path, allowed_root: Path) -> None:
        """Verify that resolved target_path is strictly within allowed_root directory."""
        resolved_target = target_path.resolve()
        resolved_root = allowed_root.resolve()
        try:
            resolved_target.relative_to(resolved_root)
        except ValueError as exc:
            logger.critical(
                "Path traversal attempt detected!",
                extra={"target_path": str(target_path), "allowed_root": str(allowed_root)},
            )
            raise GatewayError("Path traversal violation detected", code="PATH_TRAVERSAL") from exc

    def get_current_storage_usage_bytes(self) -> int:
        """Calculate total disk usage across all gateway storage directories."""
        total = 0
        for directory in [self.storage_dir, self.quarantine_dir, self.temp_dir]:
            if directory.exists():
                for entry in directory.rglob("*"):
                    if entry.is_file():
                        try:
                            total += entry.stat().st_size
                        except OSError:
                            pass
        return total

    def stream_to_temp_file(
        self,
        stream: BinaryIO,
        max_bytes: int | None = None,
    ) -> tuple[Path, int, str]:
        """
        Stream input into an isolated temp file while computing rolling SHA-256.
        Aborts immediately if max_bytes is exceeded.
        Returns (temp_path, total_bytes_written, sha256_hex).
        """
        limit = max_bytes or settings.MAX_FILE_SIZE_BYTES
        current_usage = self.get_current_storage_usage_bytes()
        if current_usage + limit > settings.MAX_STORAGE_QUOTA_BYTES:
            raise StorageQuotaExceededError(settings.MAX_STORAGE_QUOTA_BYTES)

        temp_id = f"upload_{self.generate_storage_key()}.tmp"
        temp_path = self.temp_dir / temp_id
        self._assert_path_confined(temp_path, self.temp_dir)

        sha256 = hashlib.sha256()
        bytes_written = 0

        # Open with restrictive flags: create, exclusive (no overwrite), read/write
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW  # Reject symlinks where supported

        try:
            fd = os.open(temp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    while True:
                        chunk = stream.read(settings.CHUNK_SIZE_BYTES)
                        if not chunk:
                            break
                        bytes_written += len(chunk)
                        if bytes_written > limit:
                            raise FileSizeExceededError(limit, bytes_written)
                        sha256.update(chunk)
                        f.write(chunk)
            except Exception:
                # If an error happens while writing, close and remove partial file
                if temp_path.exists():
                    try:
                        temp_path.unlink()
                    except OSError:
                        pass
                raise
        except (OSError, FileSizeExceededError, StorageQuotaExceededError):
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise

        # Enforce file permissions (0600: read/write owner only, non-executable)
        try:
            temp_path.chmod(0o600)
        except (OSError, NotImplementedError):
            pass

        return temp_path, bytes_written, sha256.hexdigest()

    def commit_to_storage(self, temp_path: Path, storage_key: str) -> Path:
        """Atomically promote temporary file to main storage vault."""
        target_path = self.storage_dir / storage_key
        self._assert_path_confined(target_path, self.storage_dir)

        # Atomic replacement
        shutil.move(str(temp_path), str(target_path))
        try:
            target_path.chmod(0o600)
        except (OSError, NotImplementedError):
            pass
        return target_path

    def move_to_quarantine(self, source_path: Path, storage_key: str) -> Path:
        """Atomically isolate suspicious or malicious file into Quarantine Vault."""
        target_path = self.quarantine_dir / storage_key
        self._assert_path_confined(target_path, self.quarantine_dir)

        if source_path.exists():
            shutil.move(str(source_path), str(target_path))
            try:
                target_path.chmod(0o600)
            except (OSError, NotImplementedError):
                pass
        return target_path

    def delete_file(self, storage_key: str, is_quarantined: bool = False) -> bool:
        """Safely delete a file from storage or quarantine."""
        target_dir = self.quarantine_dir if is_quarantined else self.storage_dir
        target_path = target_dir / storage_key
        self._assert_path_confined(target_path, target_dir)

        if target_path.exists():
            try:
                target_path.unlink()
                return True
            except OSError as exc:
                logger.error(
                    "Failed to delete file from storage",
                    extra={"storage_key": storage_key, "error": str(exc)},
                )
                return False
        return False
