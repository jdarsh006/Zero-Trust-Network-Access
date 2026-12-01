"""Unit tests for the pure decision function (Z-FR-02, 04, 05, 06, 07, 09).

Each context signal is varied on its own against a baseline request that is
permitted, proving that the signal alone can change the decision.
"""
import copy

import pytest

from ztna.pdp.engine import DENY, PERMIT, STEP_UP, decide, missing_inputs

from .conftest import WORKING_HOURS_EPOCH

NOW = WORKING_HOURS_EPOCH


def base_input(resource="research:dataset:ds-conf-003", action="read", mfa=True):
    return {
        "subject": {
            "user_id": "u-2001", "role": "researcher", "attributes": {"projects": ["climate", "genomics"]},
            "status": "active", "session_id": "s-x", "session_created_at": NOW - 600,
            "login_network": "campus_managed", "mfa_time": NOW - 60 if mfa else None, "failed_logins_15m": 0,
        },
        "device": {"device_id": "dev-ravi-laptop", "owner": "u-2001", "registered": True, "managed": True,
                   "compliant": True, "last_assessed": NOW - 60},
        "resource": {"id": resource},
        "action": action,
        "context": {"timestamp": NOW, "network": "campus_managed", "request_rate_per_min": 3},
        "risk_events": [],
    }


def run(inp, policy, now=NOW):
    return decide(inp, policy, now)


def test_baseline_confidential_read_permitted(policy):
    d = run(base_input(), policy)
    assert (d.outcome, d.rule_id, d.reason_code) == (PERMIT, "ZT-P-006", "POLICY_SATISFIED")
    assert d.risk_score is not None and d.risk_score < policy.risk.step_up


# ---- each signal varied in isolation (Z-FR-06) ------------------------------
def test_signal_device_compliance(policy):
    inp = base_input()
    inp["device"]["compliant"] = False
    d = run(inp, policy)
    assert (d.outcome, d.reason_code, d.rule_id) == (DENY, "DEVICE_NONCOMPLIANT", "ZT-G-005")


def test_signal_device_managed(policy):
    inp = base_input()
    inp["device"]["managed"] = False
    assert run(inp, policy).reason_code == "DEVICE_UNMANAGED"


@pytest.mark.parametrize("network,outcome,reason", [
    ("campus_managed", PERMIT, "POLICY_SATISFIED"),
    ("vpn", PERMIT, "POLICY_SATISFIED"),
    ("campus_wifi", DENY, "NETWORK_NOT_PERMITTED"),
    ("external", DENY, "NETWORK_NOT_PERMITTED"),
    ("unknown", DENY, "NETWORK_NOT_PERMITTED"),
])
def test_signal_network(policy, network, outcome, reason):
    inp = base_input()
    inp["context"]["network"] = network
    inp["subject"]["login_network"] = network
    d = run(inp, policy)
    assert (d.outcome, d.reason_code) == (outcome, reason)


def test_signal_time_window(policy, clock):
    clock.set_local(22, 30)  # 22:30 local, outside 07:00-21:00
    inp = base_input()
    for k in ("session_created_at",):
        inp["subject"][k] = clock.now - 600
    inp["subject"]["mfa_time"] = clock.now - 60
    inp["device"]["last_assessed"] = clock.now - 60
    inp["context"]["timestamp"] = clock.now
    d = run(inp, policy, clock.now)
    assert (d.outcome, d.reason_code) == (DENY, "OUTSIDE_PERMITTED_WINDOW")
    assert d.risk_components["off_hours"] == policy.risk.weights.off_hours


def test_signal_mfa_freshness_step_up(policy):
    inp = base_input(mfa=False)
    d = run(inp, policy)
    assert (d.outcome, d.reason_code) == (STEP_UP, "MFA_REQUIRED")
    inp["subject"]["mfa_time"] = NOW - 901  # older than 15 min
    assert run(inp, policy).outcome == STEP_UP


def test_signal_risk_step_up_then_deny(policy):
    inp = base_input(resource="research:dataset:ds-int-002", mfa=False)
    inp["risk_events"] = [{"kind": "impossible_travel", "severity": 45, "ts": NOW - 10}]
    d = run(inp, policy)
    assert (d.outcome, d.reason_code) == (STEP_UP, "RISK_REQUIRES_STEP_UP")  # Z-FR-07
    inp["subject"]["mfa_time"] = NOW - 30
    assert run(inp, policy).outcome == PERMIT  # recent step-up satisfies the risk challenge
    inp["risk_events"].append({"kind": "threat_intel_ip", "severity": 30, "ts": NOW - 5})
    d = run(inp, policy)
    assert (d.outcome, d.rule_id, d.reason_code) == (DENY, "ZT-G-004", "RISK_ABOVE_DENY_THRESHOLD")


def test_signal_failed_logins_raise_risk(policy):
    inp = base_input()
    low = run(inp, policy).risk_score
    inp["subject"]["failed_logins_15m"] = 3
    d = run(inp, policy)
    assert d.risk_score == low + 3 * policy.risk.weights.failed_login_each


def test_signal_request_rate(policy):
    inp = base_input()
    inp["context"]["request_rate_per_min"] = policy.risk.request_rate_limit_per_min + 1
    assert run(inp, policy).risk_components["request_rate"] == policy.risk.weights.request_rate


def test_signal_network_change_mid_session(policy):
    inp = base_input(resource="research:dataset:ds-int-002", mfa=False)
    inp["context"]["network"] = "vpn"
    d = run(inp, policy)
    assert d.risk_components["network_changed"] == policy.risk.weights.network_changed


# ---- least privilege / default deny (Z-FR-05) --------------------------------
def test_unknown_resource_denied(policy):
    d = run(base_input(resource="research:dataset:does-not-exist"), policy)
    assert (d.outcome, d.reason_code) == (DENY, "UNKNOWN_RESOURCE")


def test_unknown_action_denied(policy):
    d = run(base_input(action="export"), policy)
    assert (d.outcome, d.reason_code) == (DENY, "UNKNOWN_ACTION")


def test_insufficient_privilege_student(policy):
    inp = base_input()
    inp["subject"]["role"] = "student"
    assert run(inp, policy).reason_code == "NO_MATCHING_RULE"


def test_admin_role_does_not_grant_data_access(policy):
    inp = base_input()
    inp["subject"]["role"] = "admin"
    inp["subject"]["attributes"] = {"projects": []}
    assert run(inp, policy).reason_code == "NO_MATCHING_RULE"


def test_project_attribute_required(policy):
    inp = base_input(resource="research:dataset:ds-res-004")
    inp["subject"]["attributes"] = {"projects": ["climate"]}
    assert run(inp, policy).reason_code == "NOT_PROJECT_MEMBER"


def test_unknown_role_denied(policy):
    inp = base_input(resource="research:dataset:ds-pub-001")
    inp["subject"]["role"] = "visitor"
    assert run(inp, policy).reason_code == "NO_MATCHING_RULE"


def test_device_bound_to_other_subject_denied(policy):
    inp = base_input()
    inp["device"]["owner"] = "u-9999"
    assert run(inp, policy).reason_code == "DEVICE_NOT_BOUND_TO_SUBJECT"


def test_disabled_subject_denied(policy):
    inp = base_input(resource="research:dataset:ds-pub-001")
    inp["subject"]["status"] = "disabled"
    assert run(inp, policy).reason_code == "ACCOUNT_NOT_ACTIVE"


# ---- fail closed on missing / stale inputs -------------------------------------
@pytest.mark.parametrize("path", [
    "subject.role", "subject.status", "device.compliant", "device.last_assessed", "device.managed",
    "context.network", "context.timestamp", "action",
])
def test_missing_input_denied(policy, path):
    inp = base_input()
    *parents, leaf = path.split(".")
    target = inp
    for p in parents:
        target = target[p]
    target[leaf] = None
    d = run(inp, policy)
    assert (d.outcome, d.reason_code) == (DENY, "MISSING_INPUT")
    assert path in d.missing_inputs


def test_stale_posture_denied(policy):
    inp = base_input()
    inp["device"]["last_assessed"] = NOW - policy.thresholds.posture_max_age_s - 1
    assert run(inp, policy).reason_code == "STALE_POSTURE"


def test_stale_context_denied(policy):
    inp = base_input()
    inp["context"]["timestamp"] = NOW - 120
    assert run(inp, policy).reason_code == "STALE_CONTEXT"


def test_session_too_old(policy):
    inp = base_input()
    inp["subject"]["session_created_at"] = NOW - policy.thresholds.session_max_age_s - 1
    assert run(inp, policy).reason_code == "SESSION_TOO_OLD"


# ---- explainability (Z-FR-09) ----------------------------------------------------
def test_decision_is_explainable(policy):
    d = run(base_input(mfa=False), policy).to_dict()
    assert d["rule_id"] == "ZT-P-006" and d["reason_code"] == "MFA_REQUIRED"
    conds = d["evaluated"][-1]["conditions"]
    assert {c["type"] for c in conds} >= {"project_member", "device_managed", "network_in", "mfa_fresh"}
    assert set(d["risk_components"]) >= {"network", "device_noncompliant", "off_hours", "risk_events"}


def test_decide_is_deterministic(policy):
    inp = base_input()
    a, b = run(copy.deepcopy(inp), policy).to_dict(), run(copy.deepcopy(inp), policy).to_dict()
    assert a == b


def test_missing_inputs_helper_complete():
    assert missing_inputs(base_input()) == []


def test_auditor_reads_internal_dataset_with_mfa(policy):
    inp = base_input(resource="research:dataset:ds-int-002")
    inp["subject"]["role"] = "auditor"
    d = run(inp, policy)
    assert (d.outcome, d.rule_id) == (PERMIT, "ZT-P-019")


def test_auditor_needs_mfa_for_internal_dataset(policy):
    inp = base_input(resource="research:dataset:ds-int-002", mfa=False)
    inp["subject"]["role"] = "auditor"
    d = run(inp, policy)
    assert (d.outcome, d.reason_code) == (STEP_UP, "MFA_REQUIRED")