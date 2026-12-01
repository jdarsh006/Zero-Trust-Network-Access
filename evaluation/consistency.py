"""RQ1 - How accurately and consistently are request-level policies enforced
under changing device and session conditions?

Runs every demonstration scenario N times, each in a freshly built lab with
new keys, identities and a randomised start time inside working hours, and
records whether each step produced the expected status and reason code.

    python evaluation/consistency.py [--runs 30]
Outputs: evaluation/results/consistency_raw.csv, consistency_summary.csv
"""
from __future__ import annotations

import argparse
import csv
import random
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from conftest import WORKING_HOURS_EPOCH, FakeClock  # noqa: E402

from ztna.common.config import Settings  # noqa: E402
from ztna.lab.scenarios import ALL_SCENARIOS, ScenarioEnv  # noqa: E402
from ztna.lab.setup import setup_lab  # noqa: E402
from ztna.lab.stack import build_inprocess  # noqa: E402

OUT = Path(__file__).parent / "results"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    OUT.mkdir(exist_ok=True)
    raw = []
    for run in range(args.runs):
        for fn in ALL_SCENARIOS:
            tmp = Path(tempfile.mkdtemp())
            # random start between 08:00 and 19:00 local so every time window is open
            clock = FakeClock(WORKING_HOURS_EPOCH - 2 * 3600 + rng.uniform(0, 9 * 3600))
            settings = Settings(home=tmp / "h", clock=clock, scrypt_n=2**12)
            creds = setup_lab(settings, ROOT / "config" / "policy.json")
            stack = build_inprocess(settings)
            env = ScenarioEnv(settings, stack.clients, creds, advance=clock.advance,
                              pdp_pip_client=stack.clients["pip-for-pdp"])
            res = fn(env)
            for i, s in enumerate(res.steps):
                raw.append({"run": run, "scenario": res.sid, "step": i, "name": s.name,
                            "expected_status": s.expected_status, "expected_reason": s.expected_reason or "",
                            "status": s.status, "reason": s.reason or "", "passed": int(s.passed)})
            for app in stack.apps.values():
                for key in ("DB",):
                    db = app.config.get(key)
                    if db is not None:
                        db.close()
            shutil.rmtree(tmp, ignore_errors=True)
        print(f"run {run + 1}/{args.runs} done")

    with (OUT / "consistency_raw.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(raw[0]))
        w.writeheader()
        w.writerows(raw)
    agg: dict[str, list[int]] = defaultdict(list)
    for r in raw:
        agg[r["scenario"]].append(r["passed"])
    summary = [{"scenario": k, "step_executions": len(v), "passed": sum(v),
                "agreement_pct": round(100 * sum(v) / len(v), 2)} for k, v in sorted(agg.items())]
    total = sum(r["passed"] for r in raw)
    summary.append({"scenario": "ALL", "step_executions": len(raw), "passed": total,
                    "agreement_pct": round(100 * total / len(raw), 2)})
    with (OUT / "consistency_summary.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0]))
        w.writeheader()
        w.writerows(summary)
    for s in summary:
        print(f"  {s['scenario']:4s} {s['passed']:5d}/{s['step_executions']:<5d} {s['agreement_pct']:6.2f}%")


if __name__ == "__main__":
    main()
