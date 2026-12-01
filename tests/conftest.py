"""Test lab: all six services wired in-process with a controllable clock."""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ztna.common.config import Settings  # noqa: E402
from ztna.lab.scenarios import ScenarioEnv  # noqa: E402
from ztna.lab.setup import setup_lab  # noqa: E402
from ztna.lab.stack import build_inprocess  # noqa: E402
from ztna.pdp.policy_model import PolicyBundle  # noqa: E402

POLICY_PATH = ROOT / "config" / "policy.json"
# Monday 23 Nov 2026, 10:00 in Asia/Kolkata: inside every permitted time window.
WORKING_HOURS_EPOCH = datetime(2026, 11, 23, 10, 0, tzinfo=ZoneInfo("Asia/Kolkata")).timestamp()


class FakeClock:
    def __init__(self, start: float):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def set_local(self, hour: int, minute: int = 0, tz: str = "Asia/Kolkata") -> None:
        d = datetime.fromtimestamp(self.now, ZoneInfo(tz)).replace(hour=hour, minute=minute, second=0)
        self.now = d.timestamp()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(WORKING_HOURS_EPOCH)


@pytest.fixture
def lab(tmp_path, clock):
    settings = Settings(home=tmp_path / "zt_home", clock=clock, scrypt_n=2**12)
    creds = setup_lab(settings, POLICY_PATH)
    stack = build_inprocess(settings)
    env = ScenarioEnv(settings, stack.clients, creds, advance=clock.advance,
                      pdp_pip_client=stack.clients["pip-for-pdp"])
    env.stack = stack  # type: ignore[attr-defined]
    env.fake_clock = clock  # type: ignore[attr-defined]
    return env


@pytest.fixture(scope="session")
def policy() -> PolicyBundle:
    return PolicyBundle.model_validate(json.loads(POLICY_PATH.read_text()))
