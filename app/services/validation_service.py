"""Content validation service enforcing MIME detection, extension rules, and filename sanitization."""

import os
import re
import unicodedata
import zipfile
from pathlib import Path

import puremagic

from app.core.config import settings
from app.core.errors import FileValidationError

# Regex for safe filename characters after normalization
SAFE_FILENAME_REGEX = re.compile(r"^[\w\-. ]+$")

# Matrix mapping file extensions to acceptable MIME types
EXTENSION_MIME_MAP: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".txt": {"text/plain"},
    ".csv": {"text/plain", "text/csv", "application/csv"},
    ".json": {"application/json", "text/plain"},
    ".xml": {"application/xml", "text/xml", "text/plain"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".gif": {"image/gif"},
    ".zip": {"application/zip", "application/x-zip-compressed", "application/octet-stream"},
    ".tar": {"application/x-tar", "application/tar", "application/octet-stream"},
    ".gz": {"application/gzip", "application/x-gzip", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
    },
}

# Dangerous executable extensions that are unconditionally banned
DISALLOWED_EXECUTABLE_EXTENSIONS: set[str] = {
    ".exe",
    ".bat",
    ".cmd",
    ".sh",
    ".bash",
    ".ps1",
    ".vbs",
    ".js",
    ".dll",
    ".so",
    ".dylib",
    ".pif",
    ".scr",
    ".com",
    ".hta",
    ".cpl",
    ".jar",
    ".msi",
    ".bin",
    ".elf",
}


class ValidationService:
    @staticmethod
    def sanitize_filename(raw_filename: str | None) -> str:
        r"""
        Sanitize untrusted filename:
        - Normalize via Unicode NFKC
        - Strip path traversal components (.., /, \)
        - Remove null bytes and control characters
        - Prevent empty filenames
        """
        if not raw_filename or not raw_filename.strip():
            return "unnamed_upload.bin"

        # Unicode normalization
        normalized = unicodedata.normalize("NFKC", raw_filename.strip())

        # Strip null bytes and control characters
        cleaned = "".join(ch for ch in normalized if ch.isprintable() and ch != "\0")

        # Strip directory traversal and path separators
        cleaned = os.path.basename(cleaned)
        cleaned = cleaned.replace("/", "").replace("\\", "").replace("..", "")

        # Bound length to 255 characters
        if len(cleaned) > 255:
            # Preserve extension if present
            path = Path(cleaned)
            stem = path.stem[: 255 - len(path.suffix)]
            cleaned = f"{stem}{path.suffix}"

        if not cleaned or cleaned in {".", ".."}:
            return "unnamed_upload.bin"

        return cleaned

    @classmethod
    def detect_mime_type(cls, file_path: Path) -> str:
        """
        Inspect actual magic bytes on disk using puremagic.
        Falls back to safe text checks if magic bytes indicate plain text.
        """
        try:
            matches = puremagic.magic_file(str(file_path))
            if matches:
                # Return highest confidence match MIME
                for match in matches:
                    if match.mime_type:
                        return match.mime_type
        except puremagic.PureError:
            pass

        # Fallback inspection for text / JSON / EICAR files
        try:
            with open(file_path, "rb") as f:
                head = f.read(4096)

            # Check for EICAR standard antivirus test signature
            if b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" in head:
                return "text/plain"

            # Check if valid UTF-8 or ASCII plain text
            head.decode("utf-8")
            head_str = head.decode("utf-8", errors="ignore").strip()
            if (head_str.startswith("{") and head_str.endswith("}")) or (
                head_str.startswith("[") and head_str.endswith("]")
            ):
                return "application/json"
            if head_str.startswith("<?xml") or head_str.startswith("<"):
                return "application/xml"
            return "text/plain"
        except (UnicodeDecodeError, OSError):
            return "application/octet-stream"

    @classmethod
    def validate_file(cls, file_path: Path, sanitized_filename: str) -> str:
        """
        Perform complete validation:
        1. Check filename against double executable extensions
        2. Detect true content-based MIME
        3. Match extension against allowlist and MIME consistency matrix
        4. Inspect archive safety (if zip)
        Returns detected true MIME type.
        """
        extension = Path(sanitized_filename).suffix.lower()

        # Reject disallowed executable extensions
        if extension in DISALLOWED_EXECUTABLE_EXTENSIONS:
            raise FileValidationError(
                f"Executable file extension '{extension}' is prohibited.",
                reason="DISALLOWED_EXTENSION",
            )

        # Check for deceptive double extensions (e.g. document.pdf.exe)
        all_suffixes = [s.lower() for s in Path(sanitized_filename).suffixes]
        for s in all_suffixes:
            if s in DISALLOWED_EXECUTABLE_EXTENSIONS:
                raise FileValidationError(
                    f"Dangerous executable extension '{s}' found in filename.",
                    reason="DANGEROUS_EXTENSION",
                )

        if extension not in settings.ALLOWED_EXTENSIONS:
            raise FileValidationError(
                f"File extension '{extension}' is not supported.",
                reason="UNSUPPORTED_EXTENSION",
            )

        # Detect true MIME type from file content
        detected_mime = cls.detect_mime_type(file_path)

        if detected_mime not in settings.ALLOWED_MIME_TYPES:
            raise FileValidationError(
                f"Detected MIME type '{detected_mime}' is not permitted by gateway policy.",
                reason="DISALLOWED_MIME_TYPE",
            )

        # Extension and MIME consistency check
        allowed_mimes_for_ext = EXTENSION_MIME_MAP.get(extension, set())
        if allowed_mimes_for_ext and detected_mime not in allowed_mimes_for_ext:
            raise FileValidationError(
                f"MIME type '{detected_mime}' does not match file extension '{extension}'.",
                reason="MIME_EXTENSION_MISMATCH",
            )

        # Archive abuse inspection (zip bombs / traversal)
        if extension in {".zip", ".docx", ".xlsx"}:
            cls.inspect_zip_safety(file_path)

        return detected_mime

    @staticmethod
    def inspect_zip_safety(file_path: Path) -> None:
        """
        Inspect zip structure without extracting:
        - Check for path traversal in entry names
        - Check compression ratio to prevent zip bombs
        - Bound total uncompressed size and entry count
        """
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                total_uncompressed = 0
                max_uncompressed_limit = 100 * 1024 * 1024  # 100MB uncompressed limit
                max_entries = 1000

                infolist = zf.infolist()
                if len(infolist) > max_entries:
                    raise FileValidationError(
                        f"Archive entry count exceeds limit ({len(infolist)} > {max_entries}).",
                        reason="ARCHIVE_EXCESSIVE_ENTRIES",
                    )

                for info in infolist:
                    # Path traversal in zip member name
                    if ".." in info.filename or info.filename.startswith(("/", "\\")):
                        raise FileValidationError(
                            "Archive contains directory traversal references.",
                            reason="ARCHIVE_PATH_TRAVERSAL",
                        )

                    total_uncompressed += info.file_size
                    # Check expansion ratio (zip bomb defense)
                    if info.compress_size > 0:
                        ratio = info.file_size / info.compress_size
                        if ratio > 100 and info.file_size > 10 * 1024 * 1024:
                            raise FileValidationError(
                                "High compression ratio detected (potential archive bomb).",
                                reason="ARCHIVE_BOMB_DETECTED",
                            )

                if total_uncompressed > max_uncompressed_limit:
                    raise FileValidationError(
                        "Total uncompressed archive size exceeds safety threshold.",
                        reason="ARCHIVE_TOO_LARGE",
                    )
        except zipfile.BadZipFile as exc:
            raise FileValidationError("Invalid or corrupted archive.", reason="CORRUPTED_ARCHIVE") from exc
