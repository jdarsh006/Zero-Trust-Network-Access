"""PEP -> resource enforcement assertions.

When the PDP permits a request, the PEP forwards it with a short-lived,
single-use assertion signed by the PEP key and bound to the target service
(aud), HTTP method (htm), upstream path (htu), resource id (res), action (act)
and the PDP decision id. Resources accept nothing without a valid assertion,
which is what makes "bypass the enforcement point" requests fail.
"""
from __future__ import annotations

import threading
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import tokens

ASSERTION_HEADER = "X-ZT-Assertion"
ASSERTION_TYP = "zt-assert+jwt"
PEP_ISSUER = "zt-pep"


def issue(
    key: Ed25519PrivateKey,
    *,
    audience: str,
    subject: str,
    role: str,
    resource: str,
    action: str,
    method: str,
    path: str,
    decision_id: str,
    clock: Callable[[], float],
    ttl: int = 30,
) -> str:
    now = int(clock())
    return tokens.sign(
        key,
        {
            "iss": PEP_ISSUER,
            "aud": audience,
            "sub": subject,
            "role": role,
            "res": resource,
            "act": action,
            "htm": method.upper(),
            "htu": path,
            "decision_id": decision_id,
            "iat": now,
            "exp": now + ttl,
            "jti": tokens.new_id(),
        },
        typ=ASSERTION_TYP,
    )


class ReplayCache:
    """Remembers single-use identifiers until they expire."""

    def __init__(self, clock: Callable[[], float]):
        self.clock = clock
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, jti: str, expires_at: float) -> bool:
        """Return True if jti is fresh (and record it); False on replay."""
        now = self.clock()
        with self._lock:
            if len(self._seen) > 10_000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
            if jti in self._seen and self._seen[jti] > now - 5:
                return False
            self._seen[jti] = expires_at
            return True


class AssertionVerifier:
    def __init__(self, audience: str, pep_public_key: Ed25519PublicKey, clock: Callable[[], float]):
        self.audience = audience
        self.key = pep_public_key
        self.clock = clock
        self.replay = ReplayCache(clock)

    def verify(
        self,
        token: str | None,
        *,
        method: str,
        path: str,
        action: str | None = None,
        resource: str | None = None,
    ) -> dict:
        if not token:
            raise tokens.TokenError("ASSERTION_MISSING")
        claims = tokens.verify(
            token,
            self.key,
            clock=self.clock,
            audience=self.audience,
            issuer=PEP_ISSUER,
            typ=ASSERTION_TYP,
            required=("exp", "iat", "jti", "sub", "res", "act", "htm", "htu", "decision_id"),
            leeway=2,
        )
        if claims["htm"] != method.upper() or claims["htu"] != path:
            raise tokens.TokenError("ASSERTION_REQUEST_MISMATCH")
        if action is not None and claims["act"] != action:
            raise tokens.TokenError("ASSERTION_ACTION_MISMATCH")
        if resource is not None and claims["res"] != resource:
            raise tokens.TokenError("ASSERTION_RESOURCE_MISMATCH")
        if not self.replay.check_and_add(claims["jti"], float(claims["exp"])):
            raise tokens.TokenError("ASSERTION_REPLAYED")
        return claims
