"""Cryptographic utilities for API key generation and constant-time hashing."""

import hashlib
import hmac
import secrets

from app.core.config import settings


def generate_raw_api_key() -> str:
    """Generate a high-entropy cryptographically secure random API key."""
    # 32 random bytes encoded as urlsafe base64 without padding -> 43 chars
    token = secrets.token_urlsafe(32)
    return f"{settings.API_KEY_PREFIX}{token}"


def hash_api_key(raw_key: str) -> str:
    """Produce SHA-256 hex digest of the raw API key for storage."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(raw_key: str, hashed_key: str) -> bool:
    """Verify raw key against stored hash using constant-time comparison."""
    candidate_hash = hash_api_key(raw_key)
    return hmac.compare_digest(candidate_hash, hashed_key)


def get_key_prefix(raw_key: str) -> str:
    """Extract first 12 characters of key for safe auditing display."""
    return raw_key[:12] if len(raw_key) >= 12 else raw_key
