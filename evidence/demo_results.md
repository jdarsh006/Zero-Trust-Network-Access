# Demonstration results (2026-12-01T16:14:31+00:00, HTTP (live services))

Passed 8/11 scenarios. Python 3.15.2 on Windows-11-10.0.26300-SP0.

## S01 - Known user, compliant device, permitted action - PASS

Expected: Permit with policy and reason recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher reads internal dataset from managed laptop on campus | 200  | 200  | d-XwS9y5zcyj9iiGim | ZT-P-004 | 10 | pass |
| decision record holds rule, reason code and policy version | -  | - rule=ZT-P-004 reason=POLICY_SATISFIED v=1 |  |  |  | pass |

## S02 - Known user, unmanaged or non-compliant device - FAIL

Expected: Deny or step-up according to policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| unmanaged phone -> internal dataset requires step-up | 401 UNMANAGED_DEVICE_REQUIRES_MFA | 401 UNMANAGED_DEVICE_REQUIRES_MFA | d-YQay2NZ6_PRDfyGd | ZT-P-004 | 35 | pass |
| after MFA -> internal dataset permitted | 200  | 200  | d-PeMik4bmJ6tf-k9i | ZT-P-004 | 35 | pass |
| unmanaged phone -> confidential dataset denied even with MFA | 403 DEVICE_UNMANAGED | 403 DEVICE_UNMANAGED | d-IVAa9UdsUhRiWprX | ZT-P-006 | 35 | pass |
| non-compliant laptop (unpatched OS) -> internal dataset denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-sX6LHh4s0L4eJnxr | ZT-G-005 | 40 | pass |
| non-compliant laptop -> public dataset still permitted | 200  | 401 RISK_REQUIRES_STEP_UP | d--MroWApSJ6avWexI | ZT-P-002 | 40 | FAIL |

## S03 - User attempts privileged administrative action - PASS

Expected: Deny unless explicit administrative attributes and conditions are satisfied

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| researcher (with MFA) reads policy store -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-MVVs_AVTXSGyQUm5 | ZT-DEFAULT | 10 | pass |
| admin without MFA -> step-up required | 401 MFA_REQUIRED | 401 MFA_REQUIRED | d-zh7BCVDRmuifiZAu | ZT-P-015 | 20 | pass |
| admin with MFA reads policy from campus Wi-Fi -> permitted | 200  | 200  | d-fOE2hEzEy6EFQtJf | ZT-P-015 | 20 | pass |
| admin changes policy from campus Wi-Fi -> denied (network) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-RdUYh8HUoNZMry4S | ZT-P-016 | 20 | pass |
| admin, managed workstation, managed network, fresh MFA -> policy change applied | 200  | 200  | d-GVcxZ8xwY2Q9E6rC | ZT-P-016 | 10 | pass |

## S04 - Device becomes non-compliant during session - FAIL

Expected: Next protected request is denied or restricted

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| compliant -> internal dataset permitted | 200  | 200  | d-2BbAljNmp8I382sF | ZT-P-004 | 10 | pass |
| device agent reports EDR stopped (signed posture report accepted) | -  | - pip status 200 |  |  |  | pass |
| same session, same token -> internal dataset now denied | 403 DEVICE_NONCOMPLIANT | 403 DEVICE_NONCOMPLIANT | d-RubAB3XUQBQRUQt1 | ZT-G-005 | 40 | pass |
| access restricted, not removed: public dataset still permitted | 200  | 401 RISK_REQUIRES_STEP_UP | d-vPEYYEA6OE1fHLR3 | ZT-P-002 | 40 | FAIL |
| posture remediated -> internal dataset permitted again (no new login) | 200  | 200  | d-ovEr9ldrym9U1Zmw | ZT-P-004 | 10 | pass |

## S05 - Risk score increases above threshold - PASS

Expected: Access changes to step-up or deny

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| baseline: low risk -> internal dataset permitted | 200  | 200  | d-Kptlk67FjDavMWIi | ZT-P-004 | 10 | pass |
| impossible-travel signal (+45) -> step-up required | 401 RISK_REQUIRES_STEP_UP | 401 RISK_REQUIRES_STEP_UP | d-l9OAmZuasK5SHIsZ | ZT-P-004 | 55 | pass |
| after MFA, elevated-but-below-deny risk accepted | 200  | 200  | d-aqPl1nHhZlFTLVgV | ZT-P-004 | 55 | pass |
| threat-intel signal (+30) pushes risk over deny threshold -> denied despite MFA | 403 RISK_ABOVE_DENY_THRESHOLD | 403 RISK_ABOVE_DENY_THRESHOLD | d-TgGkKogfqnrFLiqE | ZT-G-004 | 85 | pass |

_risk score: baseline=10 after_event1=55 after_event2=85_

## S06 - Missing context input - PASS

Expected: Default deny; fail-closed behaviour recorded

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| device never assessed (no posture) -> even public data denied | 403 MISSING_INPUT | 403 MISSING_INPUT | d-wl0FpuVadtwzGre8 | ZT-DEFAULT | None | pass |
| decision record names the missing inputs | -  | - missing=device.compliant,device.last_assessed |  |  |  | pass |

## S07 - Expired or revoked token - PASS

Expected: Protected resource rejects request

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| valid token -> permitted | 200  | 200  | d-MvKv56wMkP9jvVzo | ZT-P-002 | 10 | pass |
| after logout, old access token -> rejected (server-side revocation) | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |
| correctly signed token whose exp is 10 minutes in the past -> rejected | 401 TOKEN_EXPIRED | 401 TOKEN_EXPIRED |  |  |  | pass |
| student session active -> public dataset permitted | 200  | 200  | d-pciXDNBm14GMgZFw | ZT-P-002 | 25 | pass |
| admin revokes the student's session | 200  | 200  | d-xxm0WC-q2g0mfgLD | ZT-P-018 | 10 | pass |
| revoked session -> rejected on next request | 401 SESSION_REVOKED | 401 SESSION_REVOKED |  |  |  | pass |

## S08 - Policy is modified without authorization - PASS

Expected: Change rejected and event logged

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| auditor (MFA) may read the policy | 200  | 200  | d-mU3-L0ELPYm1_CPO | ZT-P-015 | 10 | pass |
| auditor attempts to change the policy -> denied | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-Upr1Adp2XBgQegz8 | ZT-DEFAULT | 10 | pass |
| direct PUT to PDP admin API without PEP assertion -> 401 | -  | - status 401 |  |  |  | pass |
| rejected change written to policy audit trail | -  | - audit=('rejected', 'ASSERTION_MISSING') |  |  |  | pass |
| policy row edited in the database -> PDP fails closed | 403 POLICY_INTEGRITY_FAILURE | 403 POLICY_INTEGRITY_FAILURE | d-utcAhbdah-1E89Jj | ZT-DEFAULT | None | pass |
| original policy restored -> service resumes | 200  | 200  | d-OMAyinSD_tUIopcP | ZT-P-002 | 10 | pass |

## S09 - Different resources requested by same user - FAIL

Expected: Different decisions prove resource-sensitive policy

| Step | Expected | Actual | Decision | Rule | Risk | Result |
|---|---|---|---|---|---|---|
| VPN: public dataset -> permit | 200  | 200  | d-UFAdfHgvjYl00CCS | ZT-P-002 | 15 | pass |
| VPN: internal dataset -> permit | 200  | 200  | d-sm86W3j5NeDJG1vP | ZT-P-004 | 15 | pass |
| VPN: confidential dataset (climate member, MFA) -> permit | 200  | 403 OUTSIDE_PERMITTED_WINDOW | d-GAsnk83U_AIH2H53 | ZT-P-006 | 15 | FAIL |
| VPN: restricted dataset -> deny (managed campus network only) | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-EQ2rpSsRTQYzokk4 | ZT-P-008 | 15 | pass |
| VPN: upload to climate project folder -> permit | 201  | 201  | d-dbTTrL_eB3qg6C7m | ZT-P-013 | 15 | pass |
| VPN: download from genomics (restricted) folder -> deny | 403 NETWORK_NOT_PERMITTED | 403 NETWORK_NOT_PERMITTED | d-LFov5J8ceRMzIOqW | ZT-P-014 | 15 | pass |
| contrast - student requesting the confidential dataset: deny (no rule for role) | 403 NO_MATCHING_RULE | 403 NO_MATCHING_RULE | d-oldbmSMxG9XYSaHx | ZT-DEFAULT | 25 | pass |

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
| captured request (token + proof) first use -> permitted | 200  | 200  | d-M-D6E3Bu9iTWlHEc | ZT-P-004 | 10 | pass |
| identical request replayed -> 401 | 401 PROOF_REPLAYED | 401 PROOF_REPLAYED |  |  |  | pass |
| proof for one path reused on another -> 401 | 401 PROOF_REQUEST_MISMATCH | 401 PROOF_REQUEST_MISMATCH |  |  |  | pass |
