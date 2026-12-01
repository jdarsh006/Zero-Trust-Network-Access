"""TOTP (RFC 6238) using `cryptography`'s twofactor implementation, plus
AES-GCM encryption of TOTP seeds at rest in the IdP database."""
from __future__ import annotations

import base64
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP

STEP_S = 30
DIGITS = 6


def new_secret_b32() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    pad = "=" * (-len(secret_b32) % 8)
    return base64.b32decode(secret_b32 + pad)


def _totp(secret_b32: str) -> TOTP:
    # SHA-1 is the RFC 6238 default and what authenticator apps implement;
    # within HMAC it is not affected by SHA-1 collision attacks.
    return TOTP(_key(secret_b32), DIGITS, SHA1(), STEP_S, enforce_key_length=False)


def generate(secret_b32: str, at: float) -> str:
    return _totp(secret_b32).generate(int(at)).decode()


def verify(secret_b32: str, code: str, at: float, window: int = 1) -> int | None:
    """Return the matched time-step, or None. Accepts +/- `window` steps."""
    if not code or not code.isdigit() or len(code) != DIGITS:
        return None
    t = _totp(secret_b32)
    base_step = int(at) // STEP_S
    for offset in range(-window, window + 1):
        step = base_step + offset
        try:
            t.verify(code.encode(), step * STEP_S)
            return step
        except InvalidToken:
            continue
    return None


class SeedCipher:
    """Encrypts TOTP seeds with AES-256-GCM; key file lives in $ZT_HOME/keys."""

    def __init__(self, key: bytes):
        self._aead = AESGCM(key)

    @staticmethod
    def new_key() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    def encrypt(self, plaintext: str, aad: str) -> str:
        nonce = os.urandom(12)  # random 96-bit nonce, one per encryption
        ct = self._aead.encrypt(nonce, plaintext.encode(), aad.encode())
        return base64.b64encode(nonce + ct).decode()

    def decrypt(self, token: str, aad: str) -> str:
        raw = base64.b64decode(token)
        return self._aead.decrypt(raw[:12], raw[12:], aad.encode()).decode()
