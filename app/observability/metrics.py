"""Prometheus operational metrics definitions."""

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)

# Upload counters
UPLOADS_TOTAL = Counter(
    "fsg_uploads_total",
    "Total file upload requests received",
    ["status"],  # "accepted", "rejected"
)

REJECTED_UPLOADS_TOTAL = Counter(
    "fsg_rejected_uploads_total",
    "Count of rejected file uploads by security rule",
    ["reason"],  # "size_exceeded", "unsupported_ext", "mime_mismatch", "quota_exceeded", "bomb"
)

# Scan counters
SCANS_TOTAL = Counter(
    "fsg_scans_total",
    "Total scan jobs processed by outcome",
    ["verdict"],  # "clean", "malicious", "suspicious", "error"
)

SCAN_DURATION_SECONDS = Histogram(
    "fsg_scan_duration_seconds",
    "Scan processing duration in seconds",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 30.0),
)

QUARANTINED_FILES_TOTAL = Counter(
    "fsg_quarantined_files_total",
    "Total files isolated into the quarantine vault",
)

SCANNER_ERRORS_TOTAL = Counter(
    "fsg_scanner_errors_total",
    "Scanner engine network failures and timeouts",
    ["type"],  # "timeout", "network_error", "unexpected_response"
)

AUTH_FAILURES_TOTAL = Counter(
    "fsg_auth_failures_total",
    "Authentication failures by reason",
    ["reason"],  # "missing_key", "invalid_key", "revoked_key"
)


def get_latest_metrics() -> tuple[bytes, str]:
    """Generate Prometheus exposition format bytes and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST
