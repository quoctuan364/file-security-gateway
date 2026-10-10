"""Unit tests for cryptographic API key handling."""

from app.auth.crypto import (
    generate_raw_api_key,
    get_key_prefix,
    hash_api_key,
    verify_api_key_hash,
)


def test_generate_raw_api_key():
    key = generate_raw_api_key()
    assert key.startswith("fsg_")
    assert len(key) >= 40


def test_hash_api_key():
    key = "fsg_test_1234567890abcdef"
    h1 = hash_api_key(key)
    h2 = hash_api_key(key)
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 hex


def test_verify_api_key_hash():
    key = "fsg_secret_key_value"
    hashed = hash_api_key(key)

    assert verify_api_key_hash(key, hashed) is True
    assert verify_api_key_hash("fsg_wrong_key_value", hashed) is False


def test_get_key_prefix():
    key = "fsg_1234567890abcdef"
    prefix = get_key_prefix(key)
    assert prefix == "fsg_12345678"
    assert len(prefix) == 12
