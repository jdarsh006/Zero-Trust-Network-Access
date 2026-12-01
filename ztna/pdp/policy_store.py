"""Versioned, signed policy storage with tamper detection.

Each policy version is stored as canonical JSON together with its SHA-256
digest and an Ed25519 signature over that digest made with the PDP key.
The active policy is re-read and re-verified on every decision; if the stored
content, digest or signature no longer agree (e.g. someone edits the
database directly), the store raises PolicyIntegrityError and the PDP fails
closed (every request denied with POLICY_INTEGRITY_FAILURE).
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..common.db import Database
from .policy_model import PolicyBundle

SCHEMA = """
CREATE TABLE IF NOT EXISTS policies(
  version INTEGER PRIMARY KEY,
  content TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at REAL NOT NULL,
  created_by TEXT NOT NULL,
  comment TEXT,
  active INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS policy_audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  actor TEXT,
  operation TEXT NOT NULL,
  result TEXT NOT NULL,
  reason TEXT,
  old_version INTEGER,
  new_version INTEGER,
  old_sha256 TEXT,
  new_sha256 TEXT,
  request_id TEXT,
  decision_id TEXT
);
"""


class PolicyIntegrityError(Exception):
    pass


def canonical(content: dict) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class PolicyStore:
    def __init__(self, db: Database, signing_key: Ed25519PrivateKey):
        self.db = db
        db._conn.executescript(SCHEMA)
        self._key = signing_key
        self._pub = signing_key.public_key()
        self._cache: tuple[int, str, PolicyBundle] | None = None

    def install(self, content: dict, *, actor: str, comment: str, now: float) -> dict:
        bundle = PolicyBundle.model_validate(content)  # raises ValidationError on bad policy
        text = canonical(bundle.model_dump(mode="json", exclude_none=True))
        digest = hashlib.sha256(text.encode()).hexdigest()
        sig = base64.b64encode(self._key.sign(digest.encode())).decode()
        with self.db.transaction() as db:
            row = db.query_one("SELECT COALESCE(MAX(version),0) AS v FROM policies")
            version = int(row["v"]) + 1
            db.execute("UPDATE policies SET active=0 WHERE active=1")
            db.execute(
                "INSERT INTO policies(version, content, sha256, signature, created_at, created_by, comment, active)"
                " VALUES(?,?,?,?,?,?,?,1)",
                (version, text, digest, sig, now, actor, comment),
            )
        return {"version": version, "sha256": digest}

    def active_meta(self) -> dict | None:
        return self.db.query_one("SELECT version, sha256, created_at, created_by, comment FROM policies WHERE active=1")

    def load_active(self) -> tuple[int, str, PolicyBundle]:
        row = self.db.query_one("SELECT version, content, sha256, signature FROM policies WHERE active=1")
        if row is None:
            raise PolicyIntegrityError("NO_ACTIVE_POLICY")
        digest = hashlib.sha256(row["content"].encode()).hexdigest()
        if digest != row["sha256"]:
            raise PolicyIntegrityError("DIGEST_MISMATCH")
        if self._cache and self._cache[0] == row["version"] and self._cache[1] == digest:
            return self._cache
        try:
            self._pub.verify(base64.b64decode(row["signature"]), digest.encode())
        except (InvalidSignature, ValueError) as exc:
            raise PolicyIntegrityError("SIGNATURE_INVALID") from exc
        bundle = PolicyBundle.model_validate(json.loads(row["content"]))
        self._cache = (row["version"], digest, bundle)
        return self._cache

    def audit(self, **fields) -> None:
        cols = ",".join(fields)
        marks = ",".join("?" for _ in fields)
        self.db.execute(f"INSERT INTO policy_audit({cols}) VALUES({marks})", tuple(fields.values()))
