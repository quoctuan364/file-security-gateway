"""Structured JSON logging with security sanitization and secret masking."""

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

# Mask API keys and sensitive tokens in log outputs
API_KEY_PATTERN = re.compile(r"(fsg_[a-zA-Z0-9_\-]{20,})")
AUTH_HEADER_PATTERN = re.compile(r"(Authorization|X-API-Key)\s*[:=]\s*[^\s,;]+", re.IGNORECASE)


def sanitize_log_message(msg: str) -> str:
    """Mask credentials and strip control characters from log strings."""
    if not isinstance(msg, str):
        msg = str(msg)
    # Mask API keys
    msg = API_KEY_PATTERN.sub("fsg_***REDACTED***", msg)
    msg = AUTH_HEADER_PATTERN.sub(r"\1: [REDACTED]", msg)
    # Replace dangerous control characters (CRLF injection prevention)
    msg = msg.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return msg


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as uniform, parseable JSON lines."""

    def format(self, record: logging.LogRecord) -> str:
        log_payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_log_message(record.getMessage()),
        }

        # Include contextual attributes if present
        if hasattr(record, "request_id"):
            log_payload["request_id"] = record.request_id
        if hasattr(record, "principal_id"):
            log_payload["principal_id"] = record.principal_id
        if hasattr(record, "scan_id"):
            log_payload["scan_id"] = record.scan_id
        if hasattr(record, "audit_event"):
            log_payload["audit_event"] = record.audit_event
        if hasattr(record, "duration_ms"):
            log_payload["duration_ms"] = record.duration_ms

        if record.exc_info:
            log_payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_payload, default=str)


def setup_logging(level: int = logging.INFO) -> None:
    """Configure the root logger with StructuredJsonFormatter."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJsonFormatter())

    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Remove existing handlers to prevent duplicate lines
    for existing in list(root_logger.handlers):
        root_logger.removeHandler(existing)

    root_logger.addHandler(handler)

    # Quiet overly chatty loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


logger = logging.getLogger("file_security_gateway")
