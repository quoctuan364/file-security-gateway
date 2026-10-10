"""Authentication and API Key lifecycle management service."""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.crypto import generate_raw_api_key, get_key_prefix, hash_api_key
from app.core.errors import AuthenticationError
from app.core.logging import logger
from app.models.api_key import ApiKey
from app.models.audit import AuditEvent


class AuthService:
    def __init__(self, db: Session):
        self.db = db

    def create_api_key(
        self,
        principal_id: str,
        name: str,
        is_admin: bool = False,
    ) -> tuple[ApiKey, str]:
        """
        Create a new API key for a principal.
        Returns the persistent ApiKey model and the raw plaintext key (emitted only once).
        """
        raw_key = generate_raw_api_key()
        hashed = hash_api_key(raw_key)
        prefix = get_key_prefix(raw_key)

        api_key = ApiKey(
            principal_id=principal_id,
            name=name,
            hashed_key=hashed,
            prefix=prefix,
            is_active=True,
            is_admin=is_admin,
        )
        self.db.add(api_key)

        # Audit event
        audit = AuditEvent(
            principal_id=principal_id,
            action="API_KEY_CREATED",
            resource_id=api_key.id,
            details=f"Created key '{name}' with prefix '{prefix}' (is_admin={is_admin})",
        )
        self.db.add(audit)
        self.db.commit()
        self.db.refresh(api_key)

        logger.info(
            "Created API key",
            extra={"principal_id": principal_id, "audit_event": "API_KEY_CREATED"},
        )
        return api_key, raw_key

    def authenticate_key(self, raw_key: str) -> ApiKey:
        """
        Validate incoming raw API key against stored cryptographic hashes.
        Raises AuthenticationError if invalid or revoked.
        """
        if not raw_key or not raw_key.strip():
            raise AuthenticationError("API key cannot be empty")

        hashed = hash_api_key(raw_key.strip())
        stmt = select(ApiKey).where(ApiKey.hashed_key == hashed)
        api_key = self.db.scalars(stmt).first()

        if not api_key:
            logger.warning("Authentication failed: unrecognized API key hash")
            raise AuthenticationError("Invalid API key")

        if not api_key.is_active or api_key.revoked_at is not None:
            logger.warning(
                "Authentication failed: revoked API key",
                extra={"principal_id": api_key.principal_id},
            )
            raise AuthenticationError("API key has been revoked")

        # Update last_used_at timestamp
        api_key.last_used_at = datetime.now(UTC)
        self.db.commit()
        return api_key

    def revoke_api_key(self, key_id: str, admin_principal_id: str) -> ApiKey:
        """Revoke an active API key."""
        stmt = select(ApiKey).where(ApiKey.id == key_id)
        api_key = self.db.scalars(stmt).first()
        if not api_key:
            raise AuthenticationError("API key not found")

        api_key.is_active = False
        api_key.revoked_at = datetime.now(UTC)

        audit = AuditEvent(
            principal_id=admin_principal_id,
            action="API_KEY_REVOKED",
            resource_id=key_id,
            details=f"Key {api_key.prefix} revoked by admin {admin_principal_id}",
        )
        self.db.add(audit)
        self.db.commit()
        self.db.refresh(api_key)

        logger.info(
            "Revoked API key",
            extra={"principal_id": admin_principal_id, "audit_event": "API_KEY_REVOKED"},
        )
        return api_key
