# Requirements traceability matrix

Result columns are taken from `pytest` (81 tests) and from the live HTTP demonstration (`evidence/demo_results.md`). Re-run both before submission and update this table if anything changes.

## Functional requirements (section 3.3)

| Requirement | Design component | Implementation reference | Test ID(s) | Evidence | Result |
|---|---|---|---|---|---|
| Z-FR-01 identity service + >= 2 protected resources; authenticated and unauthenticated flows | IdP; Research API; File Service | `ztna/idp/app.py` (`login`, `step_up`, `refresh`, `logout`); `ztna/resources/research_api.py`; `ztna/resources/file_service.py` | test_identity.py::test_login_success_returns_short_lived_token, ::test_unauthenticated_request_rejected, ::test_bad_password_and_unknown_user_are_indistinguishable; S01 | logs/idp.jsonl `AUTHN_LOGIN`; demo S01 | Pass |
| Z-FR-02 machine-readable policy over subject, device, resource, action, context; decision records | Policy bundle + schema; decision log | `config/policy.json`; `ztna/pdp/policy_model.py`; `ztna/pdp/app.py::record` | test_pdp_engine.py (all); test_enforcement.py::test_decision_record_schema | docs/POLICY_CATALOGUE.md; pdp.db `decisions` | Pass |
| Z-FR-03 separate PEP and PDP | PEP service :8080, PDP service :5003 | `ztna/pep/app.py`; `ztna/pdp/engine.py` (pure) + `ztna/pdp/app.py` | test_enforcement.py::test_pdp_requires_service_token, ::test_pdp_outage_fails_closed | ARCHITECTURE.md section 1; separate processes in `scripts/run_all.py` | Pass |
| Z-FR-04 every protected request evaluated | PEP gateway loop | `ztna/pep/app.py::gateway` (introspection + PDP call per request) | test_enforcement.py::test_every_request_is_evaluated; S04, S05 | one `decisions` row per request; `X-ZT-Decision-ID` header | Pass |
| Z-FR-05 least privilege + default deny | rule matching by role, project, resource, action; default deny | `ztna/pdp/engine.py::decide` (steps 5, 8) | test_pdp_engine.py::test_unknown_resource_denied, ::test_unknown_action_denied, ::test_insufficient_privilege_student, ::test_admin_role_does_not_grant_data_access, ::test_project_attribute_required, ::test_unknown_role_denied; test_enforcement.py::test_unmapped_route_default_denied_and_logged | reason codes `NO_MATCHING_RULE`, `UNKNOWN_*`, `NOT_PROJECT_MEMBER` | Pass |
| Z-FR-06 >= 3 context signals | device compliance, managed state, network, time window, MFA age, risk (failed logins, rate, events, session age, network change) | `ztna/pdp/engine.py::_predicate`; `ztna/pdp/risk.py` | test_pdp_engine.py::test_signal_* (one test per signal) | risk_components in every decision | Pass |
| Z-FR-07 step-up or deny above risk threshold | risk thresholds 40 / 70 | `config/policy.json` `risk`; ZT-G-004; `risk_below` conditions | test_pdp_engine.py::test_signal_risk_step_up_then_deny; S05 | demo S05 (risk 0 -> 45 -> 75) | Pass |
| Z-FR-08 revoke/reduce access on posture or session change, without a new account | posture re-checked per request; session introspection per request | `ztna/pip/app.py::posture_report`; `ztna/pep/app.py` step 4 | S04 (posture), S07 (logout, admin revoke), test_identity.py::test_step_up_failure_limit_revokes_session | demo S04, S07 | Pass |
| Z-FR-09 explainable decision record without secrets | decision record with rule, inputs, reason, risk breakdown | `ztna/pdp/app.py::sanitized_inputs`, `record`; `ztna/common/seclog.py::redact` | test_pdp_engine.py::test_decision_is_explainable; test_enforcement.py::test_decision_log_contains_no_secrets, ::test_security_log_redacts_sensitive_keys | evidence/decision_records.json; DECISION_LOG.md | Pass |
| Z-FR-10 authenticated, auditable policy change | admin API via PEP + ZT-P-016; signed versions; `policy_audit` | `ztna/pdp/app.py::put_policy`; `ztna/pdp/policy_store.py` | S03, S08; test_enforcement.py::test_policy_change_takes_effect_and_is_audited, ::test_policy_update_with_invalid_schema_rejected, ::test_policy_signature_tamper_detected | pdp.db `policy_audit`; logs `POLICY_CHANGE` | Pass |

## Zero Trust principles (section 3.4)

| Principle | Where demonstrated |
|---|---|
| Verify explicitly | PEP steps 2-5 on every request (token, device proof, introspection, PDP). Tests: test_every_request_is_evaluated, S11 |
| Least privilege | Rules keyed by role and project attribute and by resource and action. The admin role does not grant data access. S09, test_admin_role_does_not_grant_data_access |
| Assume breach | 5 min tokens, per-request posture and session checks, deny guard at risk >= 70 even with MFA (S05), device-bound tokens (S11) |
| Default deny | `NO_MATCHING_RULE`, `UNKNOWN_*`, `MISSING_INPUT`, dependency outage -> deny (S06, test_missing_input_denied[*]) |
| Continuous evaluation | S04 (posture change mid-session), S05 (risk change mid-session), S07 (revocation) |
| Visibility | decision records with reason codes; admin/auditor view `/admin/decisions`; correlated request ids |
| Segmentation | separate services and ports per resource, per-resource catalogue entries and rules, audience-bound single-use assertions (S09, S10) |

## Demonstration scenarios (section 3.7)

| Scenario | Implementation | Automated test | Live evidence |
|---|---|---|---|
| Known user, compliant device, permitted action | `ztna/lab/scenarios.py::s01_permit` | test_scenario[s01_permit] | evidence/demo_results.md S01 |
| Unmanaged / non-compliant device | `s02_unmanaged_noncompliant` | test_scenario[s02...] | S02 |
| Privileged administrative action | `s03_privileged_action` | test_scenario[s03...] | S03 |
| Device becomes non-compliant during session | `s04_posture_change` | test_scenario[s04...] | S04 |
| Risk score increases above threshold | `s05_risk_increase` | test_scenario[s05...] | S05 |
| Missing context input | `s06_missing_input` (plus stale posture and PIP outage in-process) | test_scenario[s06...] | S06 |
| Expired or revoked token | `s07_expired_revoked` | test_scenario[s07...] (real expiry via clock) | S07 (expired token minted with lab IdP key) |
| Policy modified without authorisation | `s08_policy_tamper` | test_scenario[s08...] | S08 |
| Different resources, same user | `s09_resource_sensitivity` | test_scenario[s09...] | S09 |
| Direct access bypassing PEP | `s10_bypass` | test_scenario[s10...] | S10 |
| (extra) Stolen token and request replay | `s11_token_theft` | test_scenario[s11...] | S11 |

## Required design artefacts (section 3.6)

| Artefact | Location |
|---|---|
| Zero Trust logical architecture | docs/ARCHITECTURE.md section 1 |
| Trust-boundary and request-flow diagram | docs/ARCHITECTURE.md sections 2-3 |
| Policy catalogue | docs/POLICY_CATALOGUE.md (generated) |
| Identity-role-attribute matrix, resource classification matrix | README.md "Lab identities"; docs/POLICY_CATALOGUE.md |
| Device posture model and simulation method | docs/RISK_MODEL.md; `ztna/pip/app.py`; `ZTClient.report_posture` |
| Risk scoring method | docs/RISK_MODEL.md |
| Threat model | docs/THREAT_MODEL.md |
| Decision-log schema and privacy analysis | docs/DECISION_LOG.md |
