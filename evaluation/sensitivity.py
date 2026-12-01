"""RQ3 - How sensitive are decisions to the risk weights and thresholds?

For every request in the synthetic population, the decision under the
baseline policy is compared with the decision when ONE parameter is changed
(one-at-a-time sensitivity analysis). Reports the share of decisions that
change and the direction of change.

    python evaluation/sensitivity.py
Outputs: evaluation/results/sensitivity_raw.csv, sensitivity_summary.csv,
         sensitivity_thresholds.csv, sensitivity.png
"""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

from population import FACTORS, load_policy, population  # noqa: E402

from ztna.pdp.engine import decide  # noqa: E402

OUT = Path(__file__).parent / "results"
SCALAR_WEIGHTS = ["device_unmanaged", "device_noncompliant", "posture_age_max", "off_hours", "failed_login_each",
                  "session_age_max", "network_changed", "risk_event_cap"]


def variant(policy, *, weight=None, factor=1.0, step_up=None, deny=None):
    data = policy.model_dump()
    if weight == "network":
        data["risk"]["weights"]["network"] = {k: round(v * factor) for k, v in data["risk"]["weights"]["network"].items()}
    elif weight:
        data["risk"]["weights"][weight] = min(100, round(data["risk"]["weights"][weight] * factor))
    if step_up is not None:
        data["risk"]["step_up"] = step_up
    if deny is not None:
        data["risk"]["deny"] = deny
    return type(policy).model_validate(data)


def outcomes(policy, pop):
    return [decide(inp, policy, now).outcome for _f, inp, now in pop]


def main() -> None:
    OUT.mkdir(exist_ok=True)
    base_policy = load_policy()
    pop = list(population())
    base = outcomes(base_policy, pop)
    n = len(pop)
    dist = Counter(base)
    print(f"population: {n} requests; baseline outcomes: {dict(dist)}")

    with (OUT / "sensitivity_raw.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FACTORS + ["baseline_outcome"])
        for (f, _i, _n), o in zip(pop, base):
            w.writerow([f[k] for k in FACTORS] + [o])

    rows = []
    for weight in ["network"] + SCALAR_WEIGHTS:
        for factor in (0.5, 1.5):
            v = outcomes(variant(base_policy, weight=weight, factor=factor), pop)
            trans = Counter(f"{a}->{b}" for a, b in zip(base, v) if a != b)
            changed = sum(trans.values())
            rows.append({"parameter": f"weight.{weight}", "change": f"x{factor}", "changed": changed,
                         "changed_pct": round(100 * changed / n, 2),
                         "transitions": "; ".join(f"{k}:{c}" for k, c in trans.most_common())})
    with (OUT / "sensitivity_summary.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    trows = []
    for su in (30, 35, 40, 45, 50):
        for dn in (60, 65, 70, 75, 80):
            v = outcomes(variant(base_policy, step_up=su, deny=dn), pop)
            c = Counter(v)
            trows.append({"step_up": su, "deny": dn, "permit_pct": round(100 * c["permit"] / n, 2),
                          "step_up_pct": round(100 * c["step_up"] / n, 2), "deny_pct": round(100 * c["deny"] / n, 2),
                          "changed_vs_baseline_pct": round(100 * sum(a != b for a, b in zip(base, v)) / n, 2)})
    with (OUT / "sensitivity_thresholds.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(trows[0]))
        w.writeheader()
        w.writerows(trows)

    print("\nOne-at-a-time weight sensitivity (share of the population whose decision changes):")
    for r in rows:
        print(f"  {r['parameter']:28s} {r['change']:5s} {r['changed_pct']:6.2f}%  {r['transitions']}")
    print("\nThreshold grid (step_up, deny) -> changed vs baseline:")
    for r in trows:
        print(f"  step_up={r['step_up']:2d} deny={r['deny']:2d}  permit={r['permit_pct']:5.1f}% "
              f"step_up={r['step_up_pct']:5.1f}% deny={r['deny_pct']:5.1f}%  changed={r['changed_vs_baseline_pct']:5.2f}%")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
        labels = [r["parameter"].replace("weight.", "") for r in rows if r["change"] == "x1.5"]
        lo = [r["changed_pct"] for r in rows if r["change"] == "x0.5"]
        hi = [r["changed_pct"] for r in rows if r["change"] == "x1.5"]
        y = range(len(labels))
        axes[0].barh([i + 0.2 for i in y], hi, height=0.4, label="weight x1.5", color="#2a6f97")
        axes[0].barh([i - 0.2 for i in y], lo, height=0.4, label="weight x0.5", color="#a9c5d8")
        axes[0].set_yticks(list(y), labels)
        axes[0].invert_yaxis()
        axes[0].set_xlabel("decisions changed (% of population)")
        axes[0].set_title("Weight sensitivity (one at a time)")
        axes[0].legend(frameon=False)
        sus, dns = (30, 35, 40, 45, 50), (60, 65, 70, 75, 80)
        grid = [[next(r["changed_vs_baseline_pct"] for r in trows if r["step_up"] == su and r["deny"] == dn)
                 for dn in dns] for su in sus]
        im = axes[1].imshow(grid, cmap="Blues", origin="lower")
        axes[1].set_xticks(range(len(dns)), dns)
        axes[1].set_yticks(range(len(sus)), sus)
        axes[1].set_xlabel("deny threshold")
        axes[1].set_ylabel("step-up threshold")
        axes[1].set_title("Decisions changed vs baseline (40/70), %")
        for i, row in enumerate(grid):
            for j, val in enumerate(row):
                axes[1].text(j, i, f"{val:.1f}", ha="center", va="center",
                             color="white" if val > max(max(grid)) * 0.6 else "black", fontsize=8)
        fig.colorbar(im, ax=axes[1], shrink=0.8)
        for ax in axes:
            for s in ("top", "right"):
                ax.spines[s].set_visible(False)
        fig.tight_layout()
        fig.savefig(OUT / "sensitivity.png", dpi=150)
        print(f"\nchart: {OUT / 'sensitivity.png'}")
    except ImportError:
        print("matplotlib not installed - skipping chart")


if __name__ == "__main__":
    main()
