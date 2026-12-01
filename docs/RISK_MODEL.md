# Risk scoring method

`score = min(100, round(sum(components)))`, computed by `ztna/pdp/risk.py` for every request. All weights and thresholds are stored in the signed policy bundle (`risk` section of `config/policy.json`), so changing them is an audited policy change.

| Component | Input signal (source) | Weight in v1 | Rationale (laboratory judgement, not a standard) |
|---|---|---|---|
| network | network category from source address (PEP) | managed campus 0, VPN 5, campus Wi-Fi 10, external 20, unknown 35 | Each step away from the managed network removes one layer of control. "Unknown" (unparseable address) is treated as the worst case. |
| device_unmanaged | registry `managed` flag (PIP) | 15 | A BYOD device may be healthy but cannot be remotely wiped or inspected. |
| device_noncompliant | posture: patched, encrypted, firewall, EDR (PIP) | 30 | A known-unhealthy device is a likely compromise vector. Guard ZT-G-005 also blocks non-public data. |
| posture_age | time since last signed posture report | up to 10, linear to 15 min | Older evidence is weaker evidence. After 15 min the request is denied outright (STALE_POSTURE). |
| off_hours | local time outside 07:00-21:00 Asia/Kolkata | 10 | Most legitimate lab work happens in this window. Off-hours use is unusual but not malicious. |
| failed_logins | failed password attempts for the user in 15 min (IdP) | 5 each, cap 20 | Possible password guessing against the account. |
| session_age | time since login | up to 10, linear to 8 h | Long sessions give a stolen token more time to be used. |
| request_rate | requests in the last 60 s for the session (PEP) | 15 if > 60/min | Possible scripted scraping or exfiltration. |
| network_changed | current network differs from login network | 10 | Mid-session movement can indicate token replay from elsewhere. |
| risk_events | sum of severities of simulated events in 1 h (PIP) | cap 80 | External signals such as impossible travel or threat-intelligence hits. The cap of 80 lets a strong external signal exceed the deny threshold alone. |

## Thresholds

| Threshold | Value | Effect |
|---|---|---|
| step_up | 40 | `risk_below step_up` fails -> **step-up**. A step-up within the last 10 min satisfies it (`satisfied_by_mfa_within_s: 600`), as long as risk stays below the deny threshold. |
| deny | 70 | Guard ZT-G-004 -> **deny** for every resource, even with fresh MFA ("assume breach"). |
| restricted / admin | 25 | Strict, non-compensable limit for restricted data and administrative actions. |

**Worked examples (v1 weights):**

| Situation | Score | Outcome on an internal dataset |
|---|---|---|
| managed laptop, managed campus, working hours | 0-1 | permit |
| BYOD phone on campus Wi-Fi | 25 | step-up (unmanaged device), then permit |
| BYOD phone, external network, logged in on campus | 45 | network not permitted (internal) / step-up (public) |
| managed laptop + impossible-travel event (45) | 45 | step-up |
| ...plus threat-intel event (30) | 75 | deny (ZT-G-004) |

## Assumptions and limitations

- The weights are additive and independent. Real signals are correlated: an external network and an unmanaged device often occur together. Additive scoring may therefore double-count.
- Risk events are injected by a laboratory simulator (signed with the `simulator` key). No real threat-intelligence feed or behaviour analytics are used.
- Posture is self-reported by a device agent that signs its reports with the device key. Without hardware attestation (TPM/Secure Enclave), a fully compromised device could sign false reports. This is recorded as a residual risk in THREAT_MODEL.md.
- `evaluation/sensitivity.py` quantifies how far decisions move when each weight or threshold changes (RQ3). In the synthetic grid, posture age, session age and network change are held constant, so the analysis reports 0% for them. Unit tests in `tests/test_pdp_engine.py` exercise those signals instead.
