"""Base abstract class and result schema for malware scanning engines."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from app.core.state_machine import ScanState


@dataclass
class ScannerResult:
    """Standardized verdict returned by scanning engines."""

    status: ScanState
    detection_name: str | None = None
    engine_name: str = "Unknown"
    duration_ms: int = 0
    raw_output: str = ""
    error_message: str | None = None


class BaseScanner(ABC):
    """Abstract interface for all security scanners."""

    @abstractmethod
    async def ping(self) -> bool:
        """Check if scanner service is reachable and responsive."""
        pass

    @abstractmethod
    async def scan_file(self, file_path: Path) -> ScannerResult:
        """Scan a file on disk and return structured verdict."""
        pass
