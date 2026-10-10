"""Bounded background worker queue for processing file scans asynchronously."""

import asyncio

from app.core.config import settings
from app.core.logging import logger
from app.database import SessionLocal
from app.services.scan_service import ScanService


class BoundedScanWorker:
    """
    Worker pool enforcing bounded concurrency across scans.
    Prevents thread/socket exhaustion when high volume of uploads occur.
    """

    def __init__(self, max_concurrent: int | None = None):
        self.max_concurrent = max_concurrent or settings.MAX_CONCURRENT_SCANS
        self._semaphore: asyncio.Semaphore | None = None

    @property
    def semaphore(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.max_concurrent)
        return self._semaphore

    async def enqueue_and_scan(self, scan_id: str) -> None:
        """Process scan within concurrency bounds."""
        async with self.semaphore:
            db = SessionLocal()
            try:
                service = ScanService(db)
                await service.execute_scan(scan_id)
            except Exception as exc:
                logger.error(
                    "Error executing scan job",
                    extra={"scan_id": scan_id, "error": str(exc)},
                )
            finally:
                db.close()


scan_worker = BoundedScanWorker()
