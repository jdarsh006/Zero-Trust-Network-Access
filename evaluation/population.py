"""Synthetic request population for policy analysis (RQ3, RQ4).

A full factorial grid of context conditions for one researcher who belongs to
both projects, crossed with four resources of increasing sensitivity. The
grid is synthetic: it measures how the *policy* behaves across conditions,
not how often those conditions occur in a real university.
"""
from __future__ import annotations

import itertools
import json
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ztna.pdp.policy_model import PolicyBundle  # noqa: E402

DAY_EPOCH = datetime(2026, 11, 23, 10, 0, tzinfo=ZoneInfo("Asia/Kolkata")).timestamp()
NIGHT_EPOCH = datetime(2026, 11, 23, 22, 30, tzinfo=ZoneInfo("Asia/Kolkata")).timestamp()

NETWORKS = ["campus_managed", "vpn", "campus_wifi", "external", "unknown"]
DEVICES = {
    "managed_compliant": {"managed": True, "compliant": True},
    "unmanaged_compliant": {"managed": False, "compliant": True},
    "managed_noncompliant": {"managed": True, "compliant": False},
}
MFA = ["fresh", "none"]
FAILED_LOGINS = [0, 2, 4]
TIME = ["day", "night"]
RISK_EVENTS = [0, 25, 45]
RESOURCES = ["research:dataset:ds-pub-001", "research:dataset:ds-int-002",
             "research:dataset:ds-conf-003", "research:dataset:ds-res-004"]

FACTORS = ["network", "device", "mfa", "failed_logins", "time", "risk_event", "resource"]


def load_policy() -> PolicyBundle:
    return PolicyBundle.model_validate(json.loads((ROOT / "config" / "policy.json").read_text()))


def make_input(network, device, mfa, failed, time_, event, resource) -> tuple[dict, float]:
    now = DAY_EPOCH if time_ == "day" else NIGHT_EPOCH
    inp = {
        "subject": {
            "user_id": "u-2001", "role": "researcher", "attributes": {"projects": ["climate", "genomics"]},
            "status": "active", "session_id": "s-pop", "session_created_at": now - 1800,
            "login_network": network, "mfa_time": now - 120 if mfa == "fresh" else None,
            "failed_logins_15m": failed,
        },
        "device": {"device_id": "dev-x", "owner": "u-2001", "registered": True, "last_assessed": now - 120,
                   **DEVICES[device]},
        "resource": {"id": resource},
        "action": "read",
        "context": {"timestamp": now, "network": network, "request_rate_per_min": 4},
        "risk_events": [{"kind": "custom", "severity": event, "ts": now - 60}] if event else [],
    }
    return inp, now


def population():
    for combo in itertools.product(NETWORKS, DEVICES, MFA, FAILED_LOGINS, TIME, RISK_EVENTS, RESOURCES):
        inp, now = make_input(*combo)
        yield dict(zip(FACTORS, combo)), inp, now
