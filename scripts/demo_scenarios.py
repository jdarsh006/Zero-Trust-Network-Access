"""Run the demonstration scenarios over HTTP against the running services and
write an evidence pack.

    python scripts/run_all.py            # terminal 1
    python scripts/demo_scenarios.py     # terminal 2  [--only S04,S05]

Outputs (in evidence/):
  demo_results.json   every step: expected vs actual status/reason, decision id
  demo_results.md     human-readable table
  decision_records.json   the PDP decision records referenced by the steps
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ztna.common.config import Settings  # noqa: E402
from ztna.lab.scenarios import ALL_SCENARIOS, ScenarioEnv  # noqa: E402
from ztna.lab.stack import SERVICES, http_client  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated scenario ids, e.g. S01,S04")
    ap.add_argument("--out", default=str(ROOT / "evidence"))
    args = ap.parse_args()
    settings = Settings.from_env()
    creds = json.loads((settings.lab_dir / "credentials.json").read_text())
    clients = {n: http_client(settings, n) for n in SERVICES}
    env = ScenarioEnv(settings, clients, creds)
    env.refresh_all_posture()  # device agents check in before the demo

    wanted = set(args.only.split(",")) if args.only else None
    results = []
    for fn in ALL_SCENARIOS:
        sid = fn.__name__[:3].upper()
        if wanted and sid not in wanted:
            continue
        r = fn(env)
        results.append(r)
        mark = "PASS" if r.passed else "FAIL"
        print(f"[{mark}] {r.sid} {r.title}")
        for s in r.steps:
            exp = f"{s.expected_status or '-'} {s.expected_reason or ''}".strip()
            got = f"{s.status or '-'} {s.reason or ''}".strip()
            print(f"    {'ok ' if s.passed else 'XX '} {s.name}\n          expected: {exp:40s} actual: {got}")
        for n in r.notes:
            print(f"    note: {n}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "transport": "HTTP (live services)",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "passed": sum(r.passed for r in results),
        "total": len(results),
    }
    payload = {"meta": meta, "scenarios": [
        {"id": r.sid, "title": r.title, "expected": r.expected, "passed": r.passed, "notes": r.notes,
         "steps": [{k: v for k, v in asdict(s).items() if k != "decision"} for s in r.steps]} for r in results]}
    (out / "demo_results.json").write_text(json.dumps(payload, indent=2))
    decisions = {s.decision_id: s.decision for r in results for s in r.steps if s.decision}
    (out / "decision_records.json").write_text(json.dumps(decisions, indent=2))

    lines = [f"# Demonstration results ({meta['generated_at']}, {meta['transport']})", "",
             f"Passed {meta['passed']}/{meta['total']} scenarios. Python {meta['python']} on {meta['platform']}.", ""]
    for r in results:
        lines += [f"## {r.sid} - {r.title} - {'PASS' if r.passed else 'FAIL'}", "", f"Expected: {r.expected}", "",
                  "| Step | Expected | Actual | Decision | Rule | Risk | Result |",
                  "|---|---|---|---|---|---|---|"]
        for s in r.steps:
            d = s.decision or {}
            lines.append(
                f"| {s.name} | {s.expected_status or '-'} {s.expected_reason or ''} | {s.status or '-'} "
                f"{s.reason or ''} | {s.decision_id or ''} | {d.get('rule_id', '')} | {d.get('risk_score', '')} | "
                f"{'pass' if s.passed else 'FAIL'} |")
        lines += [f"\n_{n}_" for n in r.notes] + [""]
    (out / "demo_results.md").write_text("\n".join(lines))
    print(f"\n{meta['passed']}/{meta['total']} scenarios passed. Evidence written to {out}/")
    sys.exit(0 if meta["passed"] == meta["total"] else 1)


if __name__ == "__main__":
    main()
