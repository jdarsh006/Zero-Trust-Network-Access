"""Laboratory bootstrap: keys, databases, synthetic users/devices/data, policy v1.

All identities and data are synthetic. Passwords and TOTP seeds are
generated randomly at setup time and written only to
$ZT_HOME/lab/credentials.json (mode 0600, git-ignored) - nothing secret is
committed to the repository.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
from pathlib import Path

from ..common import keys, otp, passwords
from ..common.config import Settings
from ..idp.app import open_db as idp_db
from ..idp.app import seed_cipher
from ..pdp.app import open_db as pdp_db
from ..pdp.policy_store import PolicyStore
from ..pip.app import open_db as pip_db
from ..resources.file_service import storage_root
from ..resources.research_api import open_db as research_db

USERS = [
    # user_id, username, role, attributes
    ("u-1001", "asha.student", "student", {"projects": ["climate"], "department": "environmental-science"}),
    ("u-2001", "ravi.researcher", "researcher", {"projects": ["genomics", "climate"], "department": "biosciences"}),
    ("u-2002", "meera.researcher", "researcher", {"projects": ["climate"], "department": "environmental-science"}),
    ("u-3001", "darshan.admin", "admin", {"projects": [], "department": "it-services"}),
    ("u-4001", "lee.auditor", "auditor", {"projects": [], "department": "compliance"}),
]

COMPLIANT = {"os_patched": True, "disk_encrypted": True, "firewall_on": True, "edr_running": True}
DEVICES = [
    # device_id, owner, managed, posture (None = never assessed), os
    ("dev-ravi-laptop", "u-2001", True, COMPLIANT, "ubuntu-24.04"),
    ("dev-ravi-phone", "u-2001", False, COMPLIANT, "android-15"),
    ("dev-asha-laptop", "u-1001", False, COMPLIANT, "windows-11"),
    ("dev-asha-new", "u-1001", True, None, "windows-11"),
    ("dev-meera-laptop", "u-2002", True, {**COMPLIANT, "os_patched": False}, "macos-14"),
    ("dev-darshan-ws", "u-3001", True, COMPLIANT, "ubuntu-24.04"),
    ("dev-lee-laptop", "u-4001", True, COMPLIANT, "windows-11"),
]

DATASETS = [
    ("ds-pub-001", "Open weather observations", "public", None,
     {"station": "LAB-01", "readings": [{"day": 1, "temp_c": 24.1}, {"day": 2, "temp_c": 25.3}]}),
    ("ds-int-002", "Lab equipment inventory", "internal", None,
     {"items": [{"asset": "spectrometer", "room": "B-204"}, {"asset": "freezer-80", "room": "B-110"}]}),
    ("ds-conf-003", "Survey responses (synthetic)", "confidential", "climate",
     {"respondents": 3, "rows": [{"id": "R1", "score": 4}, {"id": "R2", "score": 2}, {"id": "R3", "score": 5}]}),
    ("ds-res-004", "Genome cohort (synthetic)", "restricted", "genomics",
     {"cohort": "SYN-A", "samples": [{"sample": "S-001", "variant": "rsTEST1"}]}),
]

FILES = {
    "shared": {"readme.txt": b"Shared lab material - synthetic test content.\n"},
    "climate": {"station-notes.csv": b"day,note\n1,calibrated\n2,sensor swap\n"},
    "genomics": {"cohort-manifest.csv": b"sample,batch\nS-001,B1\n"},
}


def _write_secret(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def setup_lab(settings: Settings, policy_path: Path, *, overwrite: bool = False) -> dict:
    if settings.home.exists() and any(settings.home.iterdir()):
        if not overwrite:
            raise SystemExit(f"{settings.home} is not empty; use --overwrite to rebuild the lab")
        for sub in ("keys", "data", "logs", "lab"):
            shutil.rmtree(settings.home / sub, ignore_errors=True)
    settings.ensure_dirs()
    now = settings.clock()

    # --- keys
    for name in keys.SERVICE_KEYS:
        keys.generate_keypair(settings.keys_dir, name, overwrite=True)
    _write_secret(settings.keys_dir / "idp_seed.key", otp.SeedCipher.new_key())
    _write_secret(settings.keys_dir / "pep_ip_hash.key", secrets.token_bytes(32))

    creds: dict = {"users": {}, "devices": {}}

    # --- IdP users
    db = idp_db(settings)
    cipher = seed_cipher(settings)
    for user_id, username, role, attrs in USERS:
        pw = "Lab-" + secrets.token_urlsafe(12)
        seed = otp.new_secret_b32()
        db.execute(
            "INSERT INTO users(user_id, username, pw_hash, role, attributes, totp_seed_enc) VALUES(?,?,?,?,?,?)",
            (user_id, username, passwords.hash_password(pw, settings.scrypt_n), role, json.dumps(attrs),
             cipher.encrypt(seed, aad=user_id)),
        )
        creds["users"][username] = {"user_id": user_id, "role": role, "password": pw, "totp_seed": seed}
    db.close()

    # --- PIP devices
    dev_dir = settings.lab_dir / "devices"
    dev_dir.mkdir(parents=True, exist_ok=True)
    db = pip_db(settings)
    for device_id, owner, managed, posture, os_name in DEVICES:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        dk = Ed25519PrivateKey.generate()
        keys.write_private_key(dev_dir / f"{device_id}.pem", dk)
        p = posture or {}
        db.execute(
            "INSERT INTO devices(device_id, owner, public_key, registered, managed, os, os_patched, disk_encrypted,"
            " firewall_on, edr_running, last_assessed) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (device_id, owner, keys.public_pem(dk.public_key()).decode(), 1, int(managed), os_name,
             *(None if posture is None else int(p[f]) for f in ("os_patched", "disk_encrypted", "firewall_on",
                                                               "edr_running")),
             None if posture is None else now),
        )
        creds["devices"][device_id] = {"owner": owner, "managed": managed,
                                       "key_file": str((dev_dir / f"{device_id}.pem").resolve())}
    db.close()

    # --- PDP policy v1
    db = pdp_db(settings)
    store = PolicyStore(db, keys.load_private(settings.keys_dir, "pdp"))
    meta = store.install(json.loads(Path(policy_path).read_text()), actor="bootstrap",
                         comment="initial laboratory policy", now=now)
    store.audit(ts=now, actor="bootstrap", operation="install", result="applied", reason="initial policy",
                new_version=meta["version"], new_sha256=meta["sha256"])
    db.close()

    # --- resources
    db = research_db(settings)
    for ds_id, title, sens, project, content in DATASETS:
        db.execute("INSERT INTO datasets(dataset_id, title, sensitivity, project, content) VALUES(?,?,?,?,?)",
                   (ds_id, title, sens, project, json.dumps(content)))
    db.close()
    root = storage_root(settings)
    for folder, files in FILES.items():
        (root / folder).mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (root / folder / name).write_bytes(data)

    creds["policy"] = meta
    _write_secret(settings.lab_dir / "credentials.json", json.dumps(creds, indent=2).encode())
    return creds
