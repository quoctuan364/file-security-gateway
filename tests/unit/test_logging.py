"""Unit tests for structured logging and log injection defenses."""

import json
import logging

from app.core.logging import StructuredJsonFormatter, sanitize_log_message


def test_sanitize_log_message_masks_api_key():
    """Verify API keys are masked in log strings."""
    secret_key = "fsg_live_98a7sd987fa9sd8f7a9sd8f7as9df78"
    msg = f"User authenticated with key {secret_key} successfully."
    sanitized = sanitize_log_message(msg)

    assert secret_key not in sanitized
    assert "fsg_***REDACTED***" in sanitized


def test_sanitize_log_message_masks_auth_headers():
    """Verify Authorization and X-API-Key headers are redacted."""
    header_log = "Incoming header: X-API-Key: fsg_secret_key_1234567890"
    sanitized = sanitize_log_message(header_log)

    assert "fsg_secret_key_1234567890" not in sanitized
    assert "[REDACTED]" in sanitized


def test_sanitize_log_message_strips_crlf():
    """Verify newline and carriage return characters are replaced to prevent log injection."""
    crlf_input = "Malicious payload: file\r\n2026-01-01 [INFO] Forged audit event"
    sanitized = sanitize_log_message(crlf_input)

    assert "\r" not in sanitized
    assert "\n" not in sanitized


def test_structured_json_formatter():
    """Verify formatter produces valid JSON with required schema fields."""
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Scanning file %s",
        args=("sample.pdf",),
        exc_info=None,
    )
    record.scan_id = "test-uuid-123"
    record.principal_id = "user-abc"

    output = formatter.format(record)
    parsed = json.loads(output)

    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Scanning file sample.pdf"
    assert parsed["scan_id"] == "test-uuid-123"
    assert parsed["principal_id"] == "user-abc"
    assert "timestamp" in parsed
