# Policy catalogue

_Generated from `config/policy.json` by `scripts/gen_policy_catalogue.py`. Policy id `uni-research-zt`, timezone Asia/Kolkata._

Combining algorithm: input checks (missing/stale -> deny) -> deny guards (any fires -> deny) -> permit rules (all conditions hold -> permit; only step-up conditions failed -> step-up; otherwise deny) -> no matching rule -> **default deny** (`NO_MATCHING_RULE`).

## Built-in fail-closed checks (engine, before any rule)

| Check | Decision | Reason code |
|---|---|---|
| Any required input absent (subject, device posture, resource, action, network, timestamp) | deny | MISSING_INPUT |
| Request context older than 60 s | deny | STALE_CONTEXT |
| Device posture older than 15 min | deny | STALE_POSTURE |
| Session older than 8 h | deny | SESSION_TOO_OLD |
| Resource not in catalogue | deny | UNKNOWN_RESOURCE |
| Action not defined for resource | deny | UNKNOWN_ACTION |
| Policy digest/signature invalid | deny | POLICY_INTEGRITY_FAILURE |
| PIP unreachable | deny | CONTEXT_SOURCE_UNAVAILABLE |

## Rules

| Rule ID | Purpose | Applies to (inputs matched) | Conditions | Decision | Reason code(s) on failure |
|---|---|---|---|---|---|
| ZT-G-001 | Disabled or suspended subjects never receive access. | all requests | NOT subject active | **deny** if condition holds | ACCOUNT_NOT_ACTIVE |
| ZT-G-002 | Unregistered devices never receive access. | all requests | NOT device registered | **deny** if condition holds | DEVICE_UNREGISTERED |
| ZT-G-003 | A device may only be used by the subject it is registered to (limits stolen-token reuse). | all requests | NOT device owned by subject | **deny** if condition holds | DEVICE_NOT_BOUND_TO_SUBJECT |
| ZT-G-004 | Assume breach: risk at or above the deny threshold blocks every request. | all requests | NOT risk < 70 (deny threshold) | **deny** if condition holds | RISK_ABOVE_DENY_THRESHOLD |
| ZT-G-005 | Non-compliant devices may only reach public resources. | sensitivities: internal, confidential, restricted | NOT device compliant | **deny** if condition holds | DEVICE_NONCOMPLIANT |
| ZT-P-001 | Any known role may list the dataset catalogue. | resources: research:catalog; actions: list; roles: student, researcher, admin, auditor | risk < 40 (step_up threshold) (or MFA within 10 min) | permit | RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-002 | Any known role may read public datasets. | resource_types: dataset; sensitivities: public; actions: read; roles: student, researcher, admin, auditor | risk < 40 (step_up threshold) (or MFA within 10 min) | permit | RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-003 | Researchers may update public datasets from a managed device with recent MFA. | resource_types: dataset; sensitivities: public; actions: write; roles: researcher | device managed<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-004 | Students, researchers and admins may read internal datasets on campus or VPN; unmanaged devices need MFA. | resource_types: dataset; sensitivities: internal; actions: read; roles: student, researcher, admin | network in {campus_managed, campus_wifi, vpn}<br>device managed (or MFA within 15 min)<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | NETWORK_NOT_PERMITTED (deny)<br>UNMANAGED_DEVICE_REQUIRES_MFA (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-005 | Researchers may update internal datasets from a managed device with recent MFA on campus or VPN. | resource_types: dataset; sensitivities: internal; actions: write; roles: researcher | device managed<br>network in {campus_managed, vpn}<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-006 | Project researchers may read confidential datasets: managed device, MFA, campus/VPN, permitted window, acceptable risk. | resource_types: dataset; sensitivities: confidential; actions: read; roles: researcher | project member<br>device managed<br>network in {campus_managed, vpn}<br>local time 07:00-21:00<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | NOT_PROJECT_MEMBER (deny)<br>DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>OUTSIDE_PERMITTED_WINDOW (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-007 | Project researchers may update confidential datasets under stricter MFA freshness. | resource_types: dataset; sensitivities: confidential; actions: write; roles: researcher | project member<br>device managed<br>network in {campus_managed, vpn}<br>local time 07:00-21:00<br>MFA within 5 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | NOT_PROJECT_MEMBER (deny)<br>DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>OUTSIDE_PERMITTED_WINDOW (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-008 | Project researchers may read restricted datasets only from a managed device on the managed campus network with low risk. | resource_types: dataset; sensitivities: restricted; actions: read; roles: researcher | project member<br>device managed<br>network in {campus_managed}<br>local time 08:00-20:00<br>risk < 25<br>MFA within 10 min | permit | NOT_PROJECT_MEMBER (deny)<br>DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>OUTSIDE_PERMITTED_WINDOW (deny)<br>RISK_TOO_HIGH_FOR_RESTRICTED (deny)<br>MFA_REQUIRED (step_up) |
| ZT-P-009 | Administrators may delete public or internal datasets with very recent MFA from a managed device. | resource_types: dataset; sensitivities: public, internal; actions: delete; roles: admin | device managed<br>network in {campus_managed, vpn}<br>MFA within 5 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-010 | Any known role may list and download shared public files. | resources: files:folder:shared; actions: list, download; roles: student, researcher, admin, auditor | risk < 40 (step_up threshold) (or MFA within 10 min) | permit | RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-011 | Researchers and admins may publish to the shared folder from a managed device. | resources: files:folder:shared; actions: upload; roles: researcher, admin | device managed<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-012 | Project members may list and download internal project files; unmanaged devices need MFA. | resource_types: folder; sensitivities: internal; actions: list, download; roles: student, researcher | project member<br>device managed (or MFA within 15 min)<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | NOT_PROJECT_MEMBER (deny)<br>UNMANAGED_DEVICE_REQUIRES_MFA (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-013 | Project researchers may upload or delete internal project files from a managed device with MFA. | resource_types: folder; sensitivities: internal; actions: upload, delete; roles: researcher | project member<br>device managed<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | NOT_PROJECT_MEMBER (deny)<br>DEVICE_UNMANAGED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-014 | Project researchers may use restricted project folders only under restricted-data conditions. | resource_types: folder; sensitivities: restricted; actions: list, download, upload; roles: researcher | project member<br>device managed<br>network in {campus_managed}<br>risk < 25<br>MFA within 10 min | permit | NOT_PROJECT_MEMBER (deny)<br>DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>RISK_TOO_HIGH_FOR_RESTRICTED (deny)<br>MFA_REQUIRED (step_up) |
| ZT-P-015 | Admins and auditors may read the active policy with MFA from a managed device. | resources: pdp:policy-store; actions: read; roles: admin, auditor | device managed<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-016 | Only admins may change policy: very recent MFA, managed device, campus/VPN, low risk. | resources: pdp:policy-store; actions: administer; roles: admin | device managed<br>network in {campus_managed, vpn}<br>risk < 25<br>MFA within 5 min | permit | DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>RISK_TOO_HIGH_FOR_ADMIN (deny)<br>MFA_REQUIRED (step_up) |
| ZT-P-017 | Auditors and admins may review decision records with MFA from a managed device. | resources: pdp:decision-log; actions: read; roles: auditor, admin | device managed<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |
| ZT-P-018 | Admins may revoke sessions: very recent MFA, managed device, campus/VPN, low risk. | resources: idp:sessions; actions: administer; roles: admin | device managed<br>network in {campus_managed, vpn}<br>risk < 25<br>MFA within 5 min | permit | DEVICE_UNMANAGED (deny)<br>NETWORK_NOT_PERMITTED (deny)<br>RISK_TOO_HIGH_FOR_ADMIN (deny)<br>MFA_REQUIRED (step_up) |
| ZT-P-019 | Auditors may read internal datasets with recent MFA from a managed device. | resource_types: dataset; sensitivities: internal; actions: read; roles: auditor | device managed<br>MFA within 15 min<br>risk < 40 (step_up threshold) (or MFA within 10 min) | permit | DEVICE_UNMANAGED (deny)<br>MFA_REQUIRED (step_up)<br>RISK_REQUIRES_STEP_UP (step_up) |

## Resource classification matrix

| Resource id | Type | Sensitivity | Project | Service | Actions |
|---|---|---|---|---|---|
| `research:catalog` | catalog | public | - | research-api | list |
| `research:dataset:ds-pub-001` | dataset | public | - | research-api | read, write, delete |
| `research:dataset:ds-int-002` | dataset | internal | - | research-api | read, write, delete |
| `research:dataset:ds-conf-003` | dataset | confidential | climate | research-api | read, write, delete |
| `research:dataset:ds-res-004` | dataset | restricted | genomics | research-api | read, write, delete |
| `files:folder:shared` | folder | public | - | file-service | list, download, upload, delete |
| `files:folder:climate` | folder | internal | climate | file-service | list, download, upload, delete |
| `files:folder:genomics` | folder | restricted | genomics | file-service | list, download, upload, delete |
| `pdp:policy-store` | policy | restricted | - | pdp-admin | read, administer |
| `pdp:decision-log` | audit-log | confidential | - | pdp-admin | read |
| `idp:sessions` | session-admin | restricted | - | idp-admin | administer |
