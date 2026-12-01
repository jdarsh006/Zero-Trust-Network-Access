"""Reference client used by the demo, tests and evaluation.

A client is a (user, device) pair. It holds the device private key and signs
a proof-of-possession JWT for every request (method + path + access-token
hash + fresh jti), so a stolen bearer token alone is useless.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..common import keys, otp, tokens
from ..common.netctx import LAB_SOURCE_HEADER
from ..common.transport import Response, ServiceClient

PROOF_TYP = "zt-dpop+jwt"
POSTURE_TYP = "zt-posture+jwt"


class ZTClient:
    def __init__(self, *, idp: ServiceClient, pep: ServiceClient, device_id: str,
                 device_key: Ed25519PrivateKey | Path | str, clock: Callable[[], float] = time.time,
                 source_ip: str | None = None):
        self.idp, self.pep = idp, pep
        self.device_id = device_id
        self.device_key = device_key if isinstance(device_key, Ed25519PrivateKey) else keys.load_private_file(
            Path(device_key))
        self.clock = clock
        self.source_ip = source_ip
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.session_id: str | None = None

    # ------------------------------------------------------------- helpers
    def _net_headers(self) -> dict[str, str]:
        return {LAB_SOURCE_HEADER: self.source_ip} if self.source_ip else {}

    def proof(self, method: str, path: str, token: str | None = None, jti: str | None = None) -> str:
        return tokens.sign(self.device_key, {
            "htm": method.upper(), "htu": path, "iat": int(self.clock()), "jti": jti or tokens.new_id(),
            "ath": tokens.b64url_sha256(token or self.access_token or ""),
        }, typ=PROOF_TYP)

    def _store(self, r: Response) -> Response:
        if r.status == 200:
            body = r.json() or {}
            self.access_token = body.get("access_token", self.access_token)
            self.refresh_token = body.get("refresh_token", self.refresh_token)
            self.session_id = body.get("session_id", self.session_id)
        return r

    # ------------------------------------------------------------ identity
    def login(self, username: str, password: str) -> Response:
        return self._store(self.idp.post("/auth/login", json={
            "username": username, "password": password, "device_id": self.device_id,
        }, headers=self._net_headers()))

    def step_up(self, totp_seed: str | None = None, code: str | None = None) -> Response:
        code = code or otp.generate(totp_seed or "", self.clock())
        return self._store(self.idp.post("/auth/step-up", json={"otp": code}, headers={
            "Authorization": f"Bearer {self.access_token}", **self._net_headers()}))

    def refresh(self) -> Response:
        return self._store(self.idp.post("/auth/refresh", json={"refresh_token": self.refresh_token},
                                         headers=self._net_headers()))

    def logout(self) -> Response:
        return self.idp.post("/auth/logout", headers={"Authorization": f"Bearer {self.access_token}",
                                                      **self._net_headers()})

    # ------------------------------------------------------------ resources
    def request(self, method: str, path: str, *, json=None, data: bytes | None = None,
                headers: dict | None = None, with_proof: bool = True, token: str | None = None) -> Response:
        tok = token if token is not None else self.access_token
        h = {**self._net_headers(), **(headers or {})}
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        if with_proof:
            h["X-Device-Proof"] = self.proof(method, path, tok)
        if data is not None:
            h.setdefault("Content-Type", "application/octet-stream")
        return self.pep.request(method, path, json=json, data=data, headers=h)

    def get(self, path: str, **kw) -> Response:
        return self.request("GET", path, **kw)

    def put(self, path: str, **kw) -> Response:
        return self.request("PUT", path, **kw)

    # ------------------------------------------------------------ posture agent
    def report_posture(self, pip: ServiceClient, posture: dict) -> Response:
        now = int(self.clock())
        report = tokens.sign(self.device_key, {
            "iss": self.device_id, "aud": "zt-pip", "iat": now, "exp": now + 60, "jti": tokens.new_id(),
            "posture": posture,
        }, typ=POSTURE_TYP)
        return pip.post("/posture/report", json={"report": report})
