# Demonstration results (2026-12-01T12:28:01+00:00, HTTP (live services))

Passed 11/11 scenarios. Python 3.15.2 on Windows-11-10.0.26300-SP0.

## S01 - Known user, compliant device, permitted action - PASS

Expected: Permit with policy and reason recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher reads internal dataset from managed laptop on campus | 200  | 200  | d-tmNCxXDoRP0xQFWf | ZT-P-004 | 0 | pass |
| decision record holds rule, reason code and policy version | -  | - rule=ZT-P-004 reason=POLICY_SATISFIED v=1 |  |  |  | pass |

## S02 - Known user, unmanaged or non-compliant device - PASS

Expected: Deny or step-up according to policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| unmanaged phone -> internal dataset requires step-up | 401 UNMANAGED_DEVICE_REQUIRES_MFA | 401 UNMANAGED_DEVICE_REQUIRES_MFA | d-NG-LYXoqjGXzlE_M | ZT-P-004 | 25 | pass |
| after MFA -> internal dataset permitted | 200  | 200  | d-lYjwoLsPTenLMzVx | ZT-P-004 | 25 | pass |
| unmanaged phone -> confidential dataset denied even with MFA | 403 DEVICE_UNMANAGED | 403 DEVICE_UNMANAGED | d-vL7yCGdybtbbkJlu | ZT-P-006 | 25 | pass |
| non-compliant laptop (unpatched OS) -> internal dataset denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-Di4pxbHbYpWcwidG | ZT-G-005 | 30 | pass |
| non-compliant laptop -> public dataset still permitted | 200  | 200  | d-cOLavvB4qycI4KeJ | ZT-P-002 | 30 | pass |

## S03 - User attempts privileged administrative action - PASS

Expected: Deny unless explicit administrative attributes and conditions are satisfied

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher (with MFA) reads policy store -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-3gKkxW2PLcT7mQDR | ZT-DEFAULT | 0 | pass |
| admin without MFA -> step-up required | 401 MFA_REQUIRED | 401 MFA_REQUIRED | d-3yGlo30V7zVmKV6r | ZT-P-015 | 10 | pass |
| admin with MFA reads policy from campus Wi-Fi -> permitted | 200  | 200  | d-2uYwWX886SL3Ktfz | ZT-P-015 | 10 | pass |
| admin changes policy from campus Wi-Fi -> denied (network) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-nL7C5mZuO2yldL2A | ZT-P-016 | 10 | pass |
| admin, managed workstation, managed network, fresh MFA -> policy change applied | 200  | 200  | d-Q-OgihFxBPkfDpxW | ZT-P-016 | 0 | pass |

## S04 - Device becomes non-compliant during session - PASS

Expected: Next protected request is denied or restricted

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| compliant -> internal dataset permitted | 200  | 200  | d-DIy52tIvRJ2naP23 | ZT-P-004 | 0 | pass |
| device agent reports EDR stopped (signed posture report accepted) | -  | - pip status 200 |  |  |  | pass |
| same session, same token -> internal dataset now denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-DVBbiEU-yaEmnucH | ZT-G-005 | 30 | pass |
| access restricted, not removed: public dataset still permitted | 200  | 200  | d-A4ys7_w4uJr4UpkJ | ZT-P-002 | 30 | pass |
| posture remediated -> internal dataset permitted again (no new login) | 200  | 200  | d-xVXtI-DQ0vETtMlg | ZT-P-004 | 0 | pass |

## S05 - Risk score increases above threshold - PASS

Expected: Access changes to step-up or deny

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| baseline: low risk -> internal dataset permitted | 200  | 200  | d-CkA4RdIrYsSonuz2 | ZT-P-004 | 0 | pass |
| impossible-travel signal (+45) -> step-up required | 401 RISK_REQUIRES_STEP_UP | 401 RISK_REQUIRES_STEP_UP | d-qpzDwRbfbcQYyVEs | ZT-P-004 | 45 | pass |
| after MFA, elevated-but-below-deny risk accepted | 200  | 200  | d-6KRmlJg-oaou3SPk | ZT-P-004 | 45 | pass |
| threat-intel signal (+30) pushes risk over deny threshold -> denied despite MFA | 403 RISK_ABOVE_DENY_THRESHOLD | 403 RISK_ABOVE_DENY_THRESHOLD | d-V2wPaGzHO8baSpT8 | ZT-G-004 | 75 | pass |

_risk score: baseline=0 after_event1=45 after_event2=75_

## S06 - Missing context input - PASS

Expected: Default deny; fail-closed behaviour recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| device never assessed (no posture) -> even public data denied | 403 MISSING_INPUT | 403 MISSING_INPUT | d-JzYw0yuj8Ei6nBfT | ZT-DEFAULT | None | pass |
| decision record names the missing inputs | -  | - missing=device.compliant,device.last_assessed |  |  |  | pass |

## S07 - Expired or revoked token - PASS

Expected: Protected resource rejects request

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| valid token -> permitted | 200  | 200  | d-axmxMO3OwPJkWw5H | ZT-P-002 | 0 | pass |
| after logout, old access token -> rejected (server-side revocation) | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |
| correctly signed token whose exp is 10 minutes in the past -> rejected | 401 TOKEN_EXPIRED | 401 TOKEN_EXPIRED |  |  |  | pass |
| student session active -> public dataset permitted | 200  | 200  | d-y3jgW_Do6pEktmEG | ZT-P-002 | 15 | pass |
| admin revokes the student's session | 200  | 200  | d-y8S7sDhFvLhgDWP_ | ZT-P-018 | 0 | pass |
| revoked session -> rejected on next request | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |

## S08 - Policy is modified without authorization - PASS

Expected: Change rejected and event logged

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| auditor (MFA) may read the policy | 200  | 200  | d-tqjEXgybpzEXL7ah | ZT-P-015 | 0 | pass |
| auditor attempts to change the policy -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-7HPp3VLPk5LUk-Ol | ZT-DEFAULT | 0 | pass |
| direct PUT to PDP admin API without PEP assertion -> 401 | -  | - status 401 |  |  |  | pass |
| rejected change written to policy audit trail | -  | - audit=('rejected', 'ASSERTION_MISSING') |  |  |  | pass |
| policy row edited in the database -> PDP fails closed | 403 POLICY_INTEGRITY_FAILURE | 403 POLICY_INTEGRITY_FAILURE | d-Ln31-8rnfToiQ0kh | ZT-DEFAULT | None | pass |
| original policy restored -> service resumes | 200  | 200  | d-lQc2au6TCqo7uP8q | ZT-P-002 | 0 | pass |

## S09 - Different resources requested by same user - PASS

Expected: Different decisions prove resource-sensitive policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| VPN: public dataset -> permit | 200  | 200  | d-UXpXvJXP9qHx-plf | ZT-P-002 | 5 | pass |
| VPN: internal dataset -> permit | 200  | 200  | d-5tWPXnztQrTwxUj- | ZT-P-004 | 5 | pass |
| VPN: confidential dataset (climate member, MFA) -> permit | 200  | 200  | d-SrY4bic7lFOGmpCS | ZT-P-006 | 5 | pass |
| VPN: restricted dataset -> deny (managed campus network only) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-YzGeqOyCEIwVoomF | ZT-P-008 | 5 | pass |
| VPN: upload to climate project folder -> permit | 201  | 201  | d-P5jND76KN_Kl32hj | ZT-P-013 | 5 | pass |
| VPN: download from genomics (restricted) folder -> deny | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-aJ1P3ePRmCp_paON | ZT-P-014 | 5 | pass |
| contrast - student requesting the confidential dataset: deny (no rule for role) | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-DbUvbZYSmXjxUllx | ZT-DEFAULT | 15 | pass |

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
| captured request (token + proof) first use -> permitted | 200  | 200  | d-ctMLD-TV7Txjz23J | ZT-P-004 | 0 | pass |
| identical request replayed -> 401 | 401 PROOF_REPLAYED | 401 PROOF_REPLAYED |  |  |  | pass |
| proof for one path reused on another -> 401 | 401 PROOF_REQUEST_MISMATCH | 401 PROOF_REQUEST_MISMATCH |  |  |  | pass |
