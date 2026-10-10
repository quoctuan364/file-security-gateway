"""Standalone operational CLI script for running retention cleanup jobs."""

import sys
from pathlib import Path

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.logging import logger, setup_logging
from app.database import SessionLocal
from app.services.retention_service import RetentionService


def main() -> None:
    setup_logging()
    logger.info("Starting scheduled retention cleanup run...")

    db = SessionLocal()
    try:
        service = RetentionService(db)
        purged = service.cleanup_expired_files()
        logger.info("Retention cleanup finished successfully. Purged %d files.", purged)
    except Exception as exc:
        logger.critical("Retention cleanup job encountered an error: %s", exc)
        sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    main()
