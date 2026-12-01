"""RQ4 - How much implicit trust does the prototype remove compared with a
login-once perimeter model?

Perimeter baseline (modelled, not a product): a user who has logged in and
is "inside" (campus networks or VPN) can read every internal resource for the
whole session; outside the perimeter nothing is reachable. Device posture,
MFA freshness, risk and resource sensitivity are not consulted.

Both models are applied to the same synthetic population. An "implicit-trust
exposure" is a request the perimeter permits but the Zero Trust policy would
deny or challenge.

    python evaluation/perimeter_comparison.py
Outputs: evaluation/results/perimeter_comparison.csv, perimeter_comparison.md
"""
from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).parent))

from population import FACTORS, load_policy, population  # noqa: E402

from ztna.pdp.engine import decide  # noqa: E402

OUT = Path(__file__).parent / "results"
INSIDE = {"campus_managed", "campus_wifi", "vpn"}


def perimeter(factors: dict) -> str:
    return "permit" if factors["network"] in INSIDE else "deny"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    policy = load_policy()
    rows, matrix, exposure_reasons = [], Counter(), Counter()
    by_factor: dict[str, Counter] = defaultdict(Counter)
    for f, inp, now in population():
        d = decide(inp, policy, now)
        p = perimeter(f)
        matrix[(p, d.outcome)] += 1
        exposure = p == "permit" and d.outcome != "permit"
        if exposure:
            exposure_reasons[d.reason_code] += 1
            for k in ("device", "mfa", "time", "risk_event", "resource"):
                by_factor[k][f[k]] += 1
        rows.append({**f, "perimeter": p, "zero_trust": d.outcome, "zt_reason": d.reason_code,
                     "zt_rule": d.rule_id, "risk": d.risk_score, "exposure": int(exposure)})
    with (OUT / "perimeter_comparison.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FACTORS + ["perimeter", "zero_trust", "zt_reason", "zt_rule", "risk",
                                                      "exposure"])
        w.writeheader()
        w.writerows(rows)

    n = len(rows)
    per_permit = sum(v for (p, _z), v in matrix.items() if p == "permit")
    exposures = sum(exposure_reasons.values())
    zt_only = matrix[("deny", "permit")] + matrix[("deny", "step_up")]
    lines = [
        "# Perimeter (login-once) vs Zero Trust - synthetic population",
        "",
        f"Population: {n} read requests (factorial grid, see evaluation/population.py).",
        "",
        "| Perimeter \\ Zero Trust | permit | step_up | deny |",
        "|---|---|---|---|",
    ]
    for p in ("permit", "deny"):
        lines.append(f"| {p} | {matrix[(p, 'permit')]} | {matrix[(p, 'step_up')]} | {matrix[(p, 'deny')]} |")
    lines += [
        "",
        f"- Requests the perimeter permits: {per_permit} ({100 * per_permit / n:.1f}%).",
        f"- Of those, Zero Trust denies or challenges {exposures} "
        f"({100 * exposures / max(per_permit, 1):.1f}%) - implicit-trust exposures removed.",
        f"- Requests outside the perimeter that Zero Trust permits or offers step-up for: {zt_only} "
        "(public data stays reachable off-campus without opening the network).",
        "",
        "## Why Zero Trust withheld access that the perimeter would grant (reason codes)",
        "",
        "| Reason code | Requests |",
        "|---|---|",
    ] + [f"| {k} | {v} |" for k, v in exposure_reasons.most_common()] + [
        "",
        "## Exposures by condition",
        "",
    ]
    for k, c in by_factor.items():
        lines.append(f"- **{k}**: " + ", ".join(f"{v}={c[v]}" for v in sorted(c, key=str)))
    lines += ["", "Limitation: the perimeter is a simplified model and the grid weights every condition equally; "
              "percentages describe policy behaviour over the grid, not real-world prevalence."]
    (OUT / "perimeter_comparison.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
