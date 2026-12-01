"""Ed25519 key generation and loading (python `cryptography` library).

Each component that signs something owns its own key pair:
  idp       - signs user access tokens
  pep       - signs enforcement assertions and service tokens
  pdp       - signs policy bundles and service tokens to the PIP
  simulator - laboratory-only key used to inject simulated risk events
Devices hold their own key pairs (generated for the lab by setup_lab.py).
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SERVICE_KEYS = ("idp", "pep", "pdp", "simulator")


def generate_keypair(keys_dir: Path, name: str, overwrite: bool = False) -> None:
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / f"{name}_private.pem"
    pub_path = keys_dir / f"{name}_public.pem"
    if priv_path.exists() and not overwrite:
        return
    key = Ed25519PrivateKey.generate()
    write_private_key(priv_path, key)
    pub_path.write_bytes(public_pem(key.public_key()))


def write_private_key(path: Path, key: Ed25519PrivateKey) -> None:
    data = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def public_pem(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_private(keys_dir: Path, name: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key((keys_dir / f"{name}_private.pem").read_bytes(), None)
    assert isinstance(key, Ed25519PrivateKey)
    return key


def load_public(keys_dir: Path, name: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key((keys_dir / f"{name}_public.pem").read_bytes())
    assert isinstance(key, Ed25519PublicKey)
    return key


def load_private_file(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), None)
    assert isinstance(key, Ed25519PrivateKey)
    return key


def public_from_pem_text(text: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(text.encode())
    assert isinstance(key, Ed25519PublicKey)
    return key


def thumbprint(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
