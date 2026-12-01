"""JWT helpers (PyJWT, EdDSA/Ed25519).

Expiry and issued-at are checked against the injected clock rather than by
PyJWT itself so that tests can control time deterministically. Signature,
algorithm, issuer and audience are always verified by PyJWT.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any, Callable, Iterable, Mapping

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALGORITHM = "EdDSA"
DEFAULT_LEEWAY_S = 5


class TokenError(Exception):
    """Raised when a token fails validation. ``code`` is a stable reason code."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def new_id(nbytes: int = 16) -> str:
    return secrets.token_urlsafe(nbytes)


def b64url_sha256(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode()
    return base64.urlsafe_b64encode(hashlib.sha256(value).digest()).rstrip(b"=").decode()


def sign(private_key: Ed25519PrivateKey, claims: Mapping[str, Any], typ: str = "JWT") -> str:
    return jwt.encode(dict(claims), private_key, algorithm=ALGORITHM, headers={"typ": typ})


def unverified_header(token: str) -> dict:
    try:
        return jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError("TOKEN_MALFORMED", str(exc)) from exc


def unverified_claims(token: str) -> dict:
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise TokenError("TOKEN_MALFORMED", str(exc)) from exc


def verify(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    clock: Callable[[], float],
    audience: str | Iterable[str] | None = None,
    issuer: str | None = None,
    required: Iterable[str] = ("exp", "iat", "jti"),
    typ: str | None = None,
    leeway: int = DEFAULT_LEEWAY_S,
    check_exp: bool = True,
) -> dict:
    if not token or not isinstance(token, str):
        raise TokenError("TOKEN_MISSING")
    if typ is not None and unverified_header(token).get("typ") != typ:
        raise TokenError("TOKEN_WRONG_TYPE")
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=[ALGORITHM],
            audience=audience,
            issuer=issuer,
            options={
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "verify_aud": audience is not None,
                "require": list(required),
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise TokenError("TOKEN_BAD_SIGNATURE", str(exc)) from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenError("TOKEN_WRONG_AUDIENCE", str(exc)) from exc
    except jwt.InvalidIssuerError as exc:
        raise TokenError("TOKEN_WRONG_ISSUER", str(exc)) from exc
    except jwt.MissingRequiredClaimError as exc:
        raise TokenError("TOKEN_MISSING_CLAIM", str(exc)) from exc
    except jwt.PyJWTError as exc:
        raise TokenError("TOKEN_INVALID", str(exc)) from exc

    now = clock()
    if check_exp and "exp" in claims and float(claims["exp"]) < now - leeway:
        raise TokenError("TOKEN_EXPIRED")
    if "iat" in claims and float(claims["iat"]) > now + leeway:
        raise TokenError("TOKEN_ISSUED_IN_FUTURE")
    return claims


# ---- service-to-service tokens ---------------------------------------------
SERVICE_TOKEN_HEADER = "X-Service-Token"
SERVICE_TOKEN_TYP = "zt-svc+jwt"


def issue_service_token(
    private_key: Ed25519PrivateKey, *, iss: str, aud: str, clock: Callable[[], float], ttl: int = 30
) -> str:
    now = int(clock())
    return sign(
        private_key,
        {"iss": iss, "sub": iss, "aud": aud, "iat": now, "exp": now + ttl, "jti": new_id()},
        typ=SERVICE_TOKEN_TYP,
    )


class ServiceAuthenticator:
    """Verifies X-Service-Token headers from an allow-list of calling services."""

    def __init__(self, audience: str, trusted: Mapping[str, Ed25519PublicKey], clock: Callable[[], float]):
        self.audience = audience
        self.trusted = dict(trusted)
        self.clock = clock

    def verify(self, token: str | None, allowed: Iterable[str] | None = None) -> str:
        if not token:
            raise TokenError("SERVICE_TOKEN_MISSING")
        claimed_iss = unverified_claims(token).get("iss")
        allowed_set = set(allowed) if allowed is not None else set(self.trusted)
        if claimed_iss not in allowed_set or claimed_iss not in self.trusted:
            raise TokenError("SERVICE_NOT_TRUSTED")
        verify(
            token,
            self.trusted[claimed_iss],
            clock=self.clock,
            audience=self.audience,
            issuer=claimed_iss,
            typ=SERVICE_TOKEN_TYP,
        )
        return claimed_iss
