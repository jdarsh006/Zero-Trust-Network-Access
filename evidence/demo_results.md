# Demonstration results (2026-12-02T02:39:31+00:00, HTTP (live services))

Passed 11/11 scenarios. Python 3.15.2 on Windows-11-10.0.26300-SP0.

## S01 - Known user, compliant device, permitted action - PASS

Expected: Permit with policy and reason recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher reads internal dataset from managed laptop on campus | 200  | 200  | d-Jx_bmzSyWm0Od6mj | ZT-P-004 | 0 | pass |
| decision record holds rule, reason code and policy version | -  | - rule=ZT-P-004 reason=POLICY_SATISFIED v=1 |  |  |  | pass |

## S02 - Known user, unmanaged or non-compliant device - PASS

Expected: Deny or step-up according to policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| unmanaged phone -> internal dataset requires step-up | 401 UNMANAGED_DEVICE_REQUIRES_MFA | 401 UNMANAGED_DEVICE_REQUIRES_MFA | d-Yk9ZUd9nAV1b00xB | ZT-P-004 | 25 | pass |
| after MFA -> internal dataset permitted | 200  | 200  | d-E_po5FB1Jgd-eKqe | ZT-P-004 | 25 | pass |
| unmanaged phone -> confidential dataset denied even with MFA | 403 DEVICE_UNMANAGED | 403 DEVICE_UNMANAGED | d-ckHJoHvjgae6j1At | ZT-P-006 | 25 | pass |
| non-compliant laptop (unpatched OS) -> internal dataset denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-dzZnuiJlu6FKna0h | ZT-G-005 | 30 | pass |
| non-compliant laptop -> public dataset still permitted | 200  | 200  | d-iqbiVgvjY1wAkXcq | ZT-P-002 | 30 | pass |

## S03 - User attempts privileged administrative action - PASS

Expected: Deny unless explicit administrative attributes and conditions are satisfied

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher (with MFA) reads policy store -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d--a9rGrjBg_H1efB6 | ZT-DEFAULT | 0 | pass |
| admin without MFA -> step-up required | 401 MFA_REQUIRED | 401 MFA_REQUIRED | d-SIX6ygLEV_g_JbgK | ZT-P-015 | 10 | pass |
| admin with MFA reads policy from campus Wi-Fi -> permitted | 200  | 200  | d-geQYbj6o4CkCb013 | ZT-P-015 | 10 | pass |
| admin changes policy from campus Wi-Fi -> denied (network) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-52CGiGBnyXZqIIGK | ZT-P-016 | 10 | pass |
| admin, managed workstation, managed network, fresh MFA -> policy change applied | 200  | 200  | d--rr7nBZMfaoSd9lr | ZT-P-016 | 0 | pass |

## S04 - Device becomes non-compliant during session - PASS

Expected: Next protected request is denied or restricted

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| compliant -> internal dataset permitted | 200  | 200  | d-SSh47BRmemRfFF_l | ZT-P-004 | 0 | pass |
| device agent reports EDR stopped (signed posture report accepted) | -  | - pip status 200 |  |  |  | pass |
| same session, same token -> internal dataset now denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-XMWR1AD8497X3vlT | ZT-G-005 | 30 | pass |
| access restricted, not removed: public dataset still permitted | 200  | 200  | d-FyemRCk7o4Oi7e35 | ZT-P-002 | 30 | pass |
| posture remediated -> internal dataset permitted again (no new login) | 200  | 200  | d-wxGvv7twn5f6WCfj | ZT-P-004 | 0 | pass |

## S05 - Risk score increases above threshold - PASS

Expected: Access changes to step-up or deny

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| baseline: low risk -> internal dataset permitted | 200  | 200  | d-uweqcI1cvLeWoIXY | ZT-P-004 | 0 | pass |
| impossible-travel signal (+45) -> step-up required | 401 RISK_REQUIRES_STEP_UP | 401 RISK_REQUIRES_STEP_UP | d-n6jKfksoWXidSDRp | ZT-P-004 | 45 | pass |
| after MFA, elevated-but-below-deny risk accepted | 200  | 200  | d-7a3TDfmVdGwgJBUa | ZT-P-004 | 45 | pass |
| threat-intel signal (+30) pushes risk over deny threshold -> denied despite MFA | 403 RISK_ABOVE_DENY_THRESHOLD | 403 RISK_ABOVE_DENY_THRESHOLD | d-M-fU_JnZHXGySKRh | ZT-G-004 | 75 | pass |

_risk score: baseline=0 after_event1=45 after_event2=75_

## S06 - Missing context input - PASS

Expected: Default deny; fail-closed behaviour recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| device never assessed (no posture) -> even public data denied | 403 MISSING_INPUT | 403 MISSING_INPUT | d-4iN8lAlAUmd9Cr1C | ZT-DEFAULT | None | pass |
| decision record names the missing inputs | -  | - missing=device.compliant,device.last_assessed |  |  |  | pass |

## S07 - Expired or revoked token - PASS

Expected: Protected resource rejects request

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| valid token -> permitted | 200  | 200  | d-8iPq-qnt98TqavVB | ZT-P-002 | 0 | pass |
| after logout, old access token -> rejected (server-side revocation) | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |
| correctly signed token whose exp is 10 minutes in the past -> rejected | 401 TOKEN_EXPIRED | 401 TOKEN_EXPIRED |  |  |  | pass |
| student session active -> public dataset permitted | 200  | 200  | d-NNhmKw-G7hmuCv5Z | ZT-P-002 | 15 | pass |
| admin revokes the student's session | 200  | 200  | d-E_fqb-Hkl7X3zZbA | ZT-P-018 | 0 | pass |
| revoked session -> rejected on next request | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |

## S08 - Policy is modified without authorization - PASS

Expected: Change rejected and event logged

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| auditor (MFA) may read the policy | 200  | 200  | d-_jXF4nxsBmV03GXE | ZT-P-015 | 0 | pass |
| auditor attempts to change the policy -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-EK5Uyo8NKEolp6UT | ZT-DEFAULT | 0 | pass |
| direct PUT to PDP admin API without PEP assertion -> 401 | -  | - status 401 |  |  |  | pass |
| rejected change written to policy audit trail | -  | - audit=('rejected', 'ASSERTION_MISSING') |  |  |  | pass |
| policy row edited in the database -> PDP fails closed | 403 POLICY_INTEGRITY_FAILURE | 403 POLICY_INTEGRITY_FAILURE | d-ZkPrYX6luQL2OJpy | ZT-DEFAULT | None | pass |
| original policy restored -> service resumes | 200  | 200  | d-t22k2ZTJFjaVaTP6 | ZT-P-002 | 0 | pass |

## S09 - Different resources requested by same user - PASS

Expected: Different decisions prove resource-sensitive policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| VPN: public dataset -> permit | 200  | 200  | d-f39W1PpzZHkRO701 | ZT-P-002 | 6 | pass |
| VPN: internal dataset -> permit | 200  | 200  | d-CwqULcxoI4jpEJZi | ZT-P-004 | 6 | pass |
| VPN: confidential dataset (climate member, MFA) -> permit | 200  | 200  | d-OdbrzUr-6MTufdnF | ZT-P-006 | 6 | pass |
| VPN: restricted dataset -> deny (managed campus network only) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-C2wJhG5EBHNKZig7 | ZT-P-008 | 6 | pass |
| VPN: upload to climate project folder -> permit | 201  | 201  | d-UYZmEfN_sL9P_0l9 | ZT-P-013 | 6 | pass |
| VPN: download from genomics (restricted) folder -> deny | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-2rPYzNjw4S0n0cCA | ZT-P-014 | 6 | pass |
| contrast - student requesting the confidential dataset: deny (no rule for role) | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-wukJi0dPQlENg3bJ | ZT-DEFAULT | 16 | pass |

## S10 - Attempted direct access bypassing enforcement point - PASS

Expected: Resource rejects or cannot service the request

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| direct call to Research API with no assertion -> 401 | -  | - status 401 |  |  |  | pass |
| direct call to File Service with no assertion -> 401 | -  | - status 401 |  |  |  | pass |
| forged assertion (attacker key) -> 401 | -  | - status 401 |  |  |  | pass |
| genuine assertion accepted once, replay rejected | -  | - first 200, replay 401 |  |  |  | pass |
| assertion for public dataset reused for confidential path -> 401 | -  | - status 401 |  |  |  | pass |

## S11 - Stolen token and replayed request (threat model) - PASS

Expected: Token alone is useless; replayed proofs rejected

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| stolen token, no device proof -> 401 | 401 PROOF_MISSING | 401 PROOF_MISSING |  |  |  | pass |
| stolen token + proof signed by attacker's own device key -> 401 | 401 PROOF_BAD_SIGNATURE | 401 PROOF_BAD_SIGNATURE |  |  |  | pass |
| captured request (token + proof) first use -> permitted | 200  | 200  | d-12VBthp_nyT5Ahzm | ZT-P-004 | 1 | pass |
| identical request replayed -> 401 | 401 PROOF_REPLAYED | 401 PROOF_REPLAYED |  |  |  | pass |
| proof for one path reused on another -> 401 | 401 PROOF_REQUEST_MISMATCH | 401 PROOF_REQUEST_MISMATCH |  |  |  | pass |
