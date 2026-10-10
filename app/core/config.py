"""Application configuration and environment settings."""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # General Environment
    PROJECT_NAME: str = "Privacy-First File Security Gateway"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    APP_HOST: str = "0.0.0.0"  # nosec B104 - In container deployments, 0.0.0.0 binds container network interface
    APP_PORT: int = 8000

    # Storage Paths & Limits
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    STORAGE_BASE_DIR: Path = Field(default=Path("./data/storage"))
    QUARANTINE_DIR: Path = Field(default=Path("./data/quarantine"))
    TEMP_UPLOAD_DIR: Path = Field(default=Path("./data/temp"))

    MAX_FILE_SIZE_BYTES: int = 25 * 1024 * 1024  # 25 MB
    MAX_STORAGE_QUOTA_BYTES: int = 5 * 1024 * 1024 * 1024  # 5 GB
    CHUNK_SIZE_BYTES: int = 64 * 1024  # 64 KB streaming buffer

    # Retention Policies (Hours)
    CLEAN_FILE_RETENTION_HOURS: int = 24
    QUARANTINE_RETENTION_HOURS: int = 168  # 7 days
    FAILED_FILE_RETENTION_HOURS: int = 12

    # Database
    DATABASE_URL: str = "sqlite:///./data/gateway.db"

    # ClamAV Scanner Engine
    CLAMAV_HOST: str = "127.0.0.1"
    CLAMAV_PORT: int = 3310
    CLAMAV_TIMEOUT_SECONDS: float = 15.0
    CLAMAV_STREAM_CHUNK_SIZE_BYTES: int = 64 * 1024

    # Worker & Concurrency Controls
    MAX_CONCURRENT_SCANS: int = 4
    SCAN_QUEUE_MAX_SIZE: int = 50

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60

    # Allowed Content Policy
    ALLOWED_EXTENSIONS: set[str] = {
        ".pdf",
        ".txt",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".csv",
        ".json",
        ".xml",
        ".zip",
        ".tar",
        ".gz",
        ".docx",
        ".xlsx",
    }

    ALLOWED_MIME_TYPES: set[str] = {
        "application/pdf",
        "text/plain",
        "text/csv",
        "application/json",
        "application/xml",
        "text/xml",
        "image/png",
        "image/jpeg",
        "image/gif",
        "application/zip",
        "application/x-zip-compressed",
        "application/x-tar",
        "application/gzip",
        "application/x-gzip",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/octet-stream",  # for raw bounded archives / byte data where verified
    }

    # API Key Configuration
    API_KEY_PREFIX: str = "fsg_"

    def setup_directories(self) -> None:
        """Ensure runtime directories exist with safe permissions."""
        for path in [self.STORAGE_BASE_DIR, self.QUARANTINE_DIR, self.TEMP_UPLOAD_DIR]:
            resolved = path.resolve() if not path.is_absolute() else path
            resolved.mkdir(parents=True, exist_ok=True)
            try:
                # Restrict permissions (owner read/write/execute on directory)
                resolved.chmod(0o700)
            except (OSError, NotImplementedError):
                pass  # Windows ACLs differ from POSIX modes


settings = Settings()
