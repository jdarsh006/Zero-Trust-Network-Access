# Decision log schema and privacy analysis

## Where decisions and events are recorded

| Record | Location | Written by |
|---|---|---|
| Policy decision (one per protected request) | `pdp.db` table `decisions` and `logs/pdp.jsonl` (`POLICY_DECISION`) | PDP, **before** the decision is returned. If the write fails, no decision is returned and the PEP denies (`PDP_ERROR`). |
| Enforcement outcome | `logs/pep.jsonl` (`ACCESS_PERMITTED`, `ACCESS_REJECTED`, `ACCESS_STEP_UP`) | PEP |
| Authentication events | `logs/idp.jsonl` (`AUTHN_LOGIN`, `AUTHN_STEP_UP`, `AUTHN_REFRESH`, `AUTHN_LOGOUT`, `ADMIN_SESSION_REVOKE`) | IdP |
| Posture and risk events | `logs/pip.jsonl` (`POSTURE_REPORT`, `RISK_EVENT_RECORDED`) | PIP |
| Policy administration | `pdp.db` table `policy_audit` and `logs/pdp.jsonl` (`POLICY_CHANGE`, `POLICY_INTEGRITY_FAILURE`) | PDP |
| Resource access and bypass attempts | `logs/research-api.jsonl`, `logs/file-service.jsonl` (`RESOURCE_ACCESS`, `RESOURCE_MODIFY`, `BYPASS_ATTEMPT`, `ASSERTION_REJECTED`) | resources |

Every JSONL event has the common fields `ts` (ISO-8601 UTC), `service`, `event_type`, `actor`, `resource`, `action`, `decision`, `result`, `reason_code` and `request_id`, plus optional `details`. A single `X-Request-ID` and the `decision_id` join records across services.

## `decisions` table

| Column | Content | Purpose |
|---|---|---|
| decision_id | `d-` + random id | correlation with PEP and resource logs |
| ts, ts_iso | decision time | ordering, retention |
| request_id | PEP request id | cross-service trace |
| subject_id, role | pseudonymous user id (`u-2001`), role | who |
| session_ref | first 16 hex chars of SHA-256(session id) | link a session's decisions without storing the session id |
| device_id | device identifier | which device |
| resource, action | catalogue id and action | what |
| network | category only (`vpn`, `external`, ...) | context |
| source_ip_hash | HMAC-SHA-256(IP, PEP secret), 16 hex chars | correlate a source without storing the address |
| risk_score, risk_components | total and per-component breakdown | explain the risk |
| policy_version, policy_sha256 | exact policy evaluated | reproduce the decision |
| rule_id, outcome, reason_code | e.g. `ZT-P-006`, `step_up`, `MFA_REQUIRED` | explain the result |
| inputs | sanitised snapshot: role, projects, MFA age, session age, posture flags and age, network, rate, risk-event kinds | replay `decide()` offline |
| evaluation | every rule considered, each condition's result and detail, missing inputs, obligations | full explanation |

The admin view (`GET /admin/decisions` through the PEP; auditors and admins with MFA on a managed device) returns the summary columns only.

## What is never logged

Passwords, OTP codes, TOTP seeds, access tokens, refresh tokens, device proofs, assertions, private keys, raw session ids and raw IP addresses. `SecurityLogger` also redacts any key that matches password/secret/token/otp/authorization/proof/private/assertion/refresh/cookie, so a credential passed in by mistake is still replaced with `[REDACTED]`. `tests/test_enforcement.py::test_decision_log_contains_no_secrets` searches the database and every log for the real token, refresh token, session id, IP address and password.

## Privacy analysis of collected context

| Data | Personal data? | Necessity | Minimisation applied | Retention (proposed) |
|---|---|---|---|---|
| user id, role, project list | yes (pseudonymous) | required to decide and to audit | ids not names; names stay in the IdP | 90 days for decisions, 1 year for policy audit |
| device id, posture flags | yes (linked to owner) | required for posture decisions | only four boolean checks and an OS label; no software inventory, no files | 90 days |
| network category | indirect | required signal | category instead of address | 90 days |
| source IP | yes | correlation of suspicious activity | keyed hash only; key held by the PEP | 90 days |
| time of activity | yes (behavioural) | time-window and off-hours signals | stored with second resolution only in the decision record | 90 days |
| risk events | yes (inferred) | risk score | kind + severity, no raw evidence | 1 hour in the scoring window; 90 days in records |

The retention periods are proposals for the report's ethics discussion. The prototype itself does not purge records. Pseudonymisation is not anonymisation: the IdP can re-identify user ids, and anyone holding the PEP key can confirm a guessed IP address. Real deployments would need a data-protection review (for example under India's DPDP Act 2023, or GDPR for EU users) and a notice to users explaining posture and context collection.
