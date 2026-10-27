"""Passphrase encryption and key derivation for Session Bundles."""

from __future__ import annotations

import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from sentinel_ai.bundles.models import BundleDecryptionError

DEFAULT_KDF_ITERATIONS = 100_000


def derive_key(passphrase: str, salt: bytes, iterations: int = DEFAULT_KDF_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from a human passphrase using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_payload(data: bytes, passphrase: str) -> tuple[bytes, str, str]:
    """Encrypt raw binary data with AES-256-GCM derived from passphrase.

    Returns:
        tuple of (ciphertext_with_tag, salt_hex, nonce_hex)
    """
    salt = os.urandom(16)
    nonce = os.urandom(12)  # 96-bit standard GCM nonce
    key = derive_key(passphrase, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    return ciphertext, salt.hex(), nonce.hex()


def decrypt_payload(
    ciphertext: bytes,
    passphrase: str,
    salt_hex: str,
    nonce_hex: str,
    iterations: int = DEFAULT_KDF_ITERATIONS,
) -> bytes:
    """Decrypt an AES-256-GCM ciphertext using the derived passphrase key.

    Raises:
        BundleDecryptionError: If the passphrase is incorrect or data was tampered.
    """
    try:
        salt = bytes.fromhex(salt_hex)
        nonce = bytes.fromhex(nonce_hex)
        key = derive_key(passphrase, salt, iterations=iterations)

        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)
    except (InvalidTag, ValueError) as exc:
        raise BundleDecryptionError(
            "Failed to decrypt session bundle: Invalid passphrase or corrupted data."
        ) from exc
