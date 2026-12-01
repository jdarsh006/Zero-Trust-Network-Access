"""Password hashing with scrypt from the `cryptography` library (memory-hard KDF).

Format: scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>. Salts (16 bytes) come from
`secrets`. Verification uses `Scrypt.verify`, which compares in constant time.
Argon2id (argon2-cffi) is an equally acceptable choice under the module rules;
scrypt was selected so that every cryptographic primitive in the project comes
from one maintained library (`cryptography`).
"""
from __future__ import annotations

import base64
import secrets

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

R, P, DKLEN = 8, 1, 32


def _kdf(salt: bytes, n: int, r: int = R, p: int = P, length: int = DKLEN) -> Scrypt:
    return Scrypt(salt=salt, length=length, n=n, r=r, p=p)


def hash_password(password: str, n: int = 2**15) -> str:
    salt = secrets.token_bytes(16)
    dk = _kdf(salt, n).derive(password.encode())
    return "$".join(
        ["scrypt", str(n), str(R), str(P), base64.b64encode(salt).decode(), base64.b64encode(dk).decode()]
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        _kdf(base64.b64decode(salt_b64), int(n), int(r), int(p), len(expected)).verify(password.encode(), expected)
        return True
    except (InvalidKey, ValueError, TypeError):
        return False


def dummy_hash(n: int) -> str:
    """Used for unknown usernames so that timing does not reveal existence."""
    return hash_password(secrets.token_urlsafe(12), n=n)
