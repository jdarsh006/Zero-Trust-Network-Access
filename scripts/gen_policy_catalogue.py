"""Generate docs/POLICY_CATALOGUE.md from config/policy.json so the catalogue
can never drift from the policy that is actually enforced."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cond_text(c: dict, risk: dict) -> str:
    t = c["type"]
    neg = "NOT " if c.get("negate") else ""
    if t == "mfa_fresh":
        s = f"MFA within {c['max_age_s'] // 60} min"
    elif t == "network_in":
        s = "network in {" + ", ".join(c["values"]) + "}"
    elif t == "time_window":
        s = f"local time {c['start']}-{c['end']}"
    elif t == "risk_below":
        th = c["threshold"]
        val = risk[th] if isinstance(th, str) else th
        s = f"risk < {val}" + (f" ({th} threshold)" if isinstance(th, str) else "")
    else:
        s = t.replace("_", " ")
    s = neg + s
    if c.get("satisfied_by_mfa_within_s"):
        s += f" (or MFA within {c['satisfied_by_mfa_within_s'] // 60} min)"
    return s


def main() -> None:
    p = json.loads((ROOT / "config" / "policy.json").read_text())
    risk = p["risk"]
    out = [
        "# Policy catalogue",
        "",
        f"_Generated from `config/policy.json` by `scripts/gen_policy_catalogue.py`. Policy id `{p['policy_id']}`, "
        f"timezone {p['timezone']}._",
        "",
        "Combining algorithm: input checks (missing/stale -> deny) -> deny guards (any fires -> deny) -> permit rules "
        "(all conditions hold -> permit; only step-up conditions failed -> step-up; otherwise deny) -> "
        "no matching rule -> **default deny** (`NO_MATCHING_RULE`).",
        "",
        "## Built-in fail-closed checks (engine, before any rule)",
        "",
        "| Check | Decision | Reason code |",
        "|---|---|---|",
        "| Any required input absent (subject, device posture, resource, action, network, timestamp) | deny | "
        "MISSING_INPUT |",
        "| Request context older than 60 s | deny | STALE_CONTEXT |",
        f"| Device posture older than {p['thresholds']['posture_max_age_s'] // 60} min | deny | STALE_POSTURE |",
        f"| Session older than {p['thresholds']['session_max_age_s'] // 3600} h | deny | SESSION_TOO_OLD |",
        "| Resource not in catalogue | deny | UNKNOWN_RESOURCE |",
        "| Action not defined for resource | deny | UNKNOWN_ACTION |",
        "| Policy digest/signature invalid | deny | POLICY_INTEGRITY_FAILURE |",
        "| PIP unreachable | deny | CONTEXT_SOURCE_UNAVAILABLE |",
        "",
        "## Rules",
        "",
        "| Rule ID | Purpose | Applies to (inputs matched) | Conditions | Decision | Reason code(s) on failure |",
        "|---|---|---|---|---|---|",
    ]
    for r in p["rules"]:
        m = r.get("match", {})
        target = "; ".join(f"{k}: {', '.join(v)}" for k, v in m.items()) or "all requests"
        conds = "<br>".join(cond_text(c, risk) for c in r.get("conditions", []))
        if r["effect"] == "deny":
            decision, reasons = "**deny** if condition holds", r["reason"]
        else:
            decision = "permit"
            reasons = "<br>".join(f"{c['reason']} ({c['on_fail']})" for c in r.get("conditions", []))
        out.append(f"| {r['id']} | {r['purpose']} | {target} | {conds} | {decision} | {reasons} |")
    out += ["", "## Resource classification matrix", "",
            "| Resource id | Type | Sensitivity | Project | Service | Actions |", "|---|---|---|---|---|---|"]
    for rid, d in p["resources"].items():
        out.append(f"| `{rid}` | {d['type']} | {d['sensitivity']} | {d.get('project') or '-'} | {d['service']} | "
                   f"{', '.join(d['actions'])} |")
    (ROOT / "docs" / "POLICY_CATALOGUE.md").write_text("\n".join(out) + "\n")
    print("wrote docs/POLICY_CATALOGUE.md")


if __name__ == "__main__":
    main()
