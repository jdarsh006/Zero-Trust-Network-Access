"""Session risk scoring.

score = min(100, sum of weighted components). Every component is reported in
the decision record so that the score is explainable. Weights and thresholds
come from the signed policy bundle; the defaults are laboratory choices
justified in docs/RISK_MODEL.md and are NOT universal standards.
"""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from .policy_model import PolicyBundle


def _minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def in_window(ts: float, start: str, end: str, tz: str) -> bool:
    local = datetime.fromtimestamp(ts, ZoneInfo(tz))
    minute = local.hour * 60 + local.minute
    s, e = _minutes(start), _minutes(end)
    return s <= minute < e if s <= e else (minute >= s or minute < e)


def compute_risk(inp: dict, policy: PolicyBundle, now: float) -> tuple[int, dict[str, float]]:
    w = policy.risk.weights
    subj, dev, ctx = inp["subject"], inp["device"], inp["context"]
    comp: dict[str, float] = {}

    net = ctx.get("network") or "unknown"
    comp["network"] = float(w.network.get(net, w.network["unknown"]))
    comp["device_unmanaged"] = 0.0 if dev.get("managed") else float(w.device_unmanaged)
    comp["device_noncompliant"] = float(w.device_noncompliant) if dev.get("compliant") is False else 0.0

    last = dev.get("last_assessed")
    posture_age = max(0.0, now - last) if last else policy.thresholds.posture_max_age_s
    comp["posture_age"] = round(w.posture_age_max * min(1.0, posture_age / policy.thresholds.posture_max_age_s), 2)

    wh = policy.risk.working_hours
    comp["off_hours"] = 0.0 if in_window(now, wh["start"], wh["end"], policy.timezone) else float(w.off_hours)

    failures = int(subj.get("failed_logins_15m") or 0)
    comp["failed_logins"] = float(min(w.failed_login_cap, w.failed_login_each * failures))

    created = subj.get("session_created_at") or now
    s_age = max(0.0, now - created)
    comp["session_age"] = round(w.session_age_max * min(1.0, s_age / policy.thresholds.session_max_age_s), 2)

    rate = float(ctx.get("request_rate_per_min") or 0)
    comp["request_rate"] = float(w.request_rate) if rate > policy.risk.request_rate_limit_per_min else 0.0

    login_net = subj.get("login_network")
    comp["network_changed"] = float(w.network_changed) if login_net and login_net != net else 0.0

    window_start = now - policy.risk.event_window_s
    events = [e for e in inp.get("risk_events") or [] if float(e.get("ts", 0)) >= window_start]
    comp["risk_events"] = float(min(w.risk_event_cap, sum(int(e.get("severity", 0)) for e in events)))

    score = int(min(100, round(sum(comp.values()))))
    return score, comp
