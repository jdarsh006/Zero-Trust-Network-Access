"""Policy Decision Point: the pure decision function.

``decide(inputs, policy, now)`` has no I/O, which makes every decision
reproducible from its logged inputs and lets the policy be unit-tested and
analysed (see evaluation/sensitivity.py) without running any service.

Evaluation order (fail-closed at every step):
  1. Required inputs present            else DENY  MISSING_INPUT
  2. Request context fresh               else DENY  STALE_CONTEXT
  3. Device posture fresh                else DENY  STALE_POSTURE
  4. Session within maximum age          else DENY  SESSION_TOO_OLD
  5. Resource and action known           else DENY  UNKNOWN_RESOURCE / UNKNOWN_ACTION
  6. Risk score computed
  7. Deny guards (deny-overrides)        any fires -> DENY <guard reason>
  8. Permit rules matching the request   none -> DENY NO_MATCHING_RULE
       - a rule with every condition satisfied -> PERMIT
       - otherwise, a rule whose failures are all "step_up" -> STEP_UP
       - otherwise DENY with the first failing condition's reason
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .policy_model import Condition, Match, PolicyBundle, ResourceDef
from .risk import compute_risk, in_window

PERMIT, DENY, STEP_UP = "permit", "deny", "step_up"
MAX_CONTEXT_SKEW_S = 60

REQUIRED_INPUTS = (
    "subject.user_id",
    "subject.role",
    "subject.status",
    "subject.session_created_at",
    "device.device_id",
    "device.owner",
    "device.registered",
    "device.managed",
    "device.compliant",
    "device.last_assessed",
    "resource.id",
    "action",
    "context.timestamp",
    "context.network",
)


@dataclass
class Decision:
    outcome: str
    reason_code: str
    rule_id: str
    risk_score: int | None = None
    risk_components: dict[str, float] = field(default_factory=dict)
    resource: dict[str, Any] | None = None
    evaluated: list[dict] = field(default_factory=list)
    obligations: dict[str, Any] = field(default_factory=dict)
    missing_inputs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _get(d: dict, dotted: str):
    cur: Any = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def missing_inputs(inp: dict) -> list[str]:
    return [p for p in REQUIRED_INPUTS if _get(inp, p) is None]


def _matches(match: Match, res_id: str, res: ResourceDef, action: str, role: str) -> bool:
    return (
        (match.resource_types is None or res.type in match.resource_types)
        and (match.sensitivities is None or res.sensitivity in match.sensitivities)
        and (match.resources is None or res_id in match.resources)
        and (match.actions is None or action in match.actions)
        and (match.roles is None or role in match.roles)
    )


def _threshold(cond: Condition, policy: PolicyBundle) -> int:
    if cond.threshold == "step_up":
        return policy.risk.step_up
    if cond.threshold == "deny":
        return policy.risk.deny
    return int(cond.threshold)  # type: ignore[arg-type]


def _predicate(cond: Condition, inp: dict, res: ResourceDef, risk: int, policy: PolicyBundle, now: float):
    subj, dev, ctx = inp["subject"], inp["device"], inp["context"]
    t = cond.type
    detail: Any = None
    if t == "mfa_fresh":
        mfa = subj.get("mfa_time")
        detail = None if not mfa else int(now - mfa)
        ok = bool(mfa) and now - mfa <= cond.max_age_s
    elif t == "device_registered":
        ok = bool(dev.get("registered"))
    elif t == "device_managed":
        ok = bool(dev.get("managed"))
    elif t == "device_compliant":
        ok = dev.get("compliant") is True
    elif t == "device_owned_by_subject":
        ok = dev.get("owner") == subj.get("user_id")
    elif t == "network_in":
        ok = ctx.get("network") in (cond.values or [])
        detail = ctx.get("network")
    elif t == "time_window":
        ok = in_window(now, cond.start, cond.end, policy.timezone)  # type: ignore[arg-type]
    elif t == "risk_below":
        limit = _threshold(cond, policy)
        ok = risk < limit
        detail = {"risk": risk, "limit": limit}
    elif t == "project_member":
        projects = (subj.get("attributes") or {}).get("projects") or []
        ok = res.project is None or res.project in projects
        detail = res.project
    elif t == "subject_active":
        ok = subj.get("status") == "active"
    else:  # pragma: no cover - schema prevents this
        ok = False
    if cond.negate:
        ok = not ok
    # A failed condition may be compensated by a recent step-up (e.g. "managed
    # device OR fresh MFA"). Deny guards never use this (they have no on_fail).
    if not ok and cond.satisfied_by_mfa_within_s:
        mfa = subj.get("mfa_time")
        if mfa and now - mfa <= cond.satisfied_by_mfa_within_s:
            ok, detail = True, {"original": detail, "satisfied_by": "recent_mfa"}
    return ok, detail


def _deny(reason: str, rule_id: str = "ZT-DEFAULT", **kw) -> Decision:
    return Decision(outcome=DENY, reason_code=reason, rule_id=rule_id, **kw)


def decide(inp: dict, policy: PolicyBundle, now: float) -> Decision:
    missing = missing_inputs(inp)
    if missing:
        return _deny("MISSING_INPUT", missing_inputs=missing)

    subj, dev, ctx = inp["subject"], inp["device"], inp["context"]
    if abs(now - float(ctx["timestamp"])) > MAX_CONTEXT_SKEW_S:
        return _deny("STALE_CONTEXT")
    if now - float(dev["last_assessed"]) > policy.thresholds.posture_max_age_s:
        return _deny("STALE_POSTURE")
    if now - float(subj["session_created_at"]) > policy.thresholds.session_max_age_s:
        return _deny("SESSION_TOO_OLD")

    res_id = inp["resource"]["id"]
    action = inp["action"]
    res = policy.resources.get(res_id)
    if res is None:
        return _deny("UNKNOWN_RESOURCE")
    if action not in res.actions:
        return _deny("UNKNOWN_ACTION", resource=res.model_dump())

    risk, components = compute_risk(inp, policy, now)
    base = {"risk_score": risk, "risk_components": components, "resource": {"id": res_id, **res.model_dump()}}
    role = subj["role"]
    evaluated: list[dict] = []

    # 7. deny guards: a guard fires when it matches and all its predicates hold.
    for rule in (r for r in policy.rules if r.effect == "deny"):
        if not _matches(rule.match, res_id, res, action, role):
            continue
        results = [(c, *_predicate(c, inp, res, risk, policy, now)) for c in rule.conditions]
        fired = all(ok for _c, ok, _d in results)
        evaluated.append({
            "rule": rule.id, "effect": "deny", "fired": fired,
            "conditions": [{"type": c.type, "negate": c.negate, "holds": ok, "detail": d} for c, ok, d in results],
        })
        if fired:
            return Decision(outcome=DENY, reason_code=rule.reason or "GUARD_DENY", rule_id=rule.id,
                            evaluated=evaluated, **base)

    # 8. permit rules
    step_up_candidate: tuple[str, str, list[str]] | None = None
    deny_candidate: tuple[str, str] | None = None
    matched_any = False
    for rule in (r for r in policy.rules if r.effect == "permit"):
        if not _matches(rule.match, res_id, res, action, role):
            continue
        matched_any = True
        failures: list[Condition] = []
        cond_log = []
        for c in rule.conditions:
            ok, detail = _predicate(c, inp, res, risk, policy, now)
            cond_log.append({"type": c.type, "ok": ok, "detail": detail,
                             "on_fail": c.on_fail, "reason": c.reason})
            if not ok:
                failures.append(c)
        evaluated.append({"rule": rule.id, "effect": "permit", "satisfied": not failures,
                          "conditions": cond_log})
        if not failures:
            return Decision(outcome=PERMIT, reason_code="POLICY_SATISFIED", rule_id=rule.id,
                            evaluated=evaluated, **base)
        if all(f.on_fail == "step_up" for f in failures):
            if step_up_candidate is None:
                step_up_candidate = (rule.id, failures[0].reason, [f.reason for f in failures])
        elif deny_candidate is None:
            first_deny = next(f for f in failures if f.on_fail == "deny")
            deny_candidate = (rule.id, first_deny.reason)

    if not matched_any:
        return Decision(outcome=DENY, reason_code="NO_MATCHING_RULE", rule_id="ZT-DEFAULT",
                        evaluated=evaluated, **base)
    if step_up_candidate:
        rule_id, reason, reasons = step_up_candidate
        return Decision(outcome=STEP_UP, reason_code=reason, rule_id=rule_id, evaluated=evaluated,
                        obligations={"step_up": "otp", "unmet": reasons}, **base)
    assert deny_candidate is not None
    return Decision(outcome=DENY, reason_code=deny_candidate[1], rule_id=deny_candidate[0],
                    evaluated=evaluated, **base)
