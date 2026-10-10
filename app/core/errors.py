"""Custom domain exceptions for File Security Gateway."""


class GatewayError(Exception):
    """Base exception for all Gateway domain errors."""

    def __init__(self, message: str, code: str = "GATEWAY_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class InvalidStateTransitionError(GatewayError):
    """Raised when an illegal scan lifecycle transition is attempted."""

    def __init__(self, current_state: str, target_state: str):
        super().__init__(
            f"Cannot transition scan from '{current_state}' to '{target_state}'.",
            code="INVALID_STATE_TRANSITION",
        )
        self.current_state = current_state
        self.target_state = target_state


class FileValidationError(GatewayError):
    """Raised when file content or metadata violates security policies."""

    def __init__(self, message: str, reason: str):
        super().__init__(message, code="FILE_VALIDATION_ERROR")
        self.reason = reason


class FileSizeExceededError(FileValidationError):
    """Raised when uploaded file exceeds maximum configured size."""

    def __init__(self, max_bytes: int, observed_bytes: int):
        super().__init__(
            f"File size exceeds maximum allowed limit of {max_bytes} bytes.",
            reason="FILE_SIZE_EXCEEDED",
        )
        self.max_bytes = max_bytes
        self.observed_bytes = observed_bytes


class StorageQuotaExceededError(GatewayError):
    """Raised when gateway storage pool exceeds maximum configured capacity."""

    def __init__(self, quota_bytes: int):
        super().__init__(f"Gateway storage quota of {quota_bytes} bytes exceeded.", code="STORAGE_QUOTA_EXCEEDED")
        self.quota_bytes = quota_bytes


class ScannerError(GatewayError):
    """Raised when external malware scanner experiences an outage, error or timeout."""

    def __init__(self, message: str, is_timeout: bool = False):
        super().__init__(message, code="SCANNER_TIMEOUT" if is_timeout else "SCANNER_ERROR")
        self.is_timeout = is_timeout


class AuthenticationError(GatewayError):
    """Raised when client API key is missing, invalid, or revoked."""

    def __init__(self, message: str = "Invalid or missing API key"):
        super().__init__(message, code="AUTHENTICATION_FAILED")


class AuthorizationError(GatewayError):
    """Raised when client attempts to access a resource owned by another principal."""

    def __init__(self, message: str = "Access to requested resource is forbidden"):
        super().__init__(message, code="ACCESS_FORBIDDEN")


class ResourceNotFoundError(GatewayError):
    """Raised when a requested resource (e.g. scan) does not exist."""

    def __init__(self, resource_type: str, resource_id: str):
        super().__init__(f"{resource_type} with ID '{resource_id}' was not found.", code="RESOURCE_NOT_FOUND")
        self.resource_type = resource_type
        self.resource_id = resource_id
