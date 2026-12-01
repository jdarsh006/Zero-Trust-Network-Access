"""Section 3.7 demonstration scenarios, executed in-process.

Each scenario asserts every step's expected HTTP status and PDP reason code.
The same functions are run over real HTTP by scripts/demo_scenarios.py.
"""
import pytest

from ztna.lab.scenarios import ALL_SCENARIOS


@pytest.mark.parametrize("scenario", ALL_SCENARIOS, ids=lambda f: f.__name__)
def test_scenario(lab, scenario):
    result = scenario(lab)
    failed = [s for s in result.steps if not s.passed]
    assert not failed, "\n".join(
        f"{s.name}: expected {s.expected_status}/{s.expected_reason}, got {s.status}/{s.reason}" for s in failed
    )
