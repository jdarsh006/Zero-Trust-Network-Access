# zt-access: Zero Trust Network Access and Continuous Authorization

A laboratory prototype for **Project B** of the Graduate Cybersecurity Major Project. It runs six Python services in which no user, device or session is trusted because of where it connects from. Every request to a protected resource is decided on identity, device posture, resource sensitivity and context, and each decision is logged with a reason code.

```
client ──(access token + per-request device proof)──▶ PEP :8080 ──▶ Research API :5101
                                                        │  ▲    └──▶ File Service :5102
                     IdP :5001 ◀── introspect ──────────┤  │
                     PIP :5002 ◀── device key ──────────┤  │ permit / step_up / deny
                                                        └─▶ PDP :5003 ──▶ PIP (posture, risk)
```

| | |
|---|---|
| Identity | Passwords hashed with scrypt (`cryptography` library); generic login errors; lockout; TOTP step-up (no code reuse); 5-minute EdDSA access tokens bound to the device; rotating refresh tokens; server-side revocation |
| Enforcement (PEP) | Every request: token check, DPoP-style device proof (method, path, token hash, single use), session introspection, PDP decision. On permit, the request is forwarded with a single-use signed assertion that resources require |
| Decision (PDP) | Pure `decide()` function over a JSON policy validated against a schema. Default deny, deny-overrides guards, step-up obligations, explainable records. The policy is versioned, signed and re-verified on every decision |
| Context | Device registered, managed and compliant (from signed posture reports); posture age; network category; time window; MFA age; session age; failed logins; request rate; network change; simulated risk events |
| Evidence | 81 pytest tests, 11 demonstration scenarios run in-process and over live HTTP, and four evaluation scripts (one per suggested research question) |

## Quick start

Requires Python 3.11 or later (tested on 3.13.18).

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # optional; defaults work

python scripts/setup_lab.py          # keys, databases, synthetic users/devices/data, policy v1
python -m pytest                     # 81 tests, about 6 s, no servers needed

python scripts/run_all.py            # terminal 1: starts all six services
python scripts/demo_scenarios.py     # terminal 2: runs the 11 scenarios over HTTP -> evidence/
```

`setup_lab.py` writes random lab passwords and TOTP seeds to `zt_home/lab/credentials.json`. That folder is git-ignored. Never commit it. To rebuild the lab: `python scripts/setup_lab.py --overwrite`.

### Using the client yourself

```python
import json
from pathlib import Path
from ztna.client.zt_client import ZTClient
from ztna.common.transport import ServiceClient

creds = json.loads(Path("zt_home/lab/credentials.json").read_text())
ravi = creds["users"]["ravi.researcher"]
c = ZTClient(idp=ServiceClient("idp", base_url="http://127.0.0.1:5001"),
             pep=ServiceClient("pep", base_url="http://127.0.0.1:8080"),
             device_id="dev-ravi-laptop", device_key=creds["devices"]["dev-ravi-laptop"]["key_file"],
             source_ip="10.10.4.20")             # simulated campus address (lab mode only)
c.login("ravi.researcher", ravi["password"])
c.get("/research/datasets/ds-conf-003").json()  # -> step_up_required, MFA_REQUIRED
c.step_up(totp_seed=ravi["totp_seed"])
c.get("/research/datasets/ds-conf-003").json()  # -> dataset
```

Each response carries `X-ZT-Decision-ID`. Look it up in `zt_home/data/pdp.db` (table `decisions`) to see the rule, inputs, risk breakdown and reason.

## Lab identities (synthetic)

| User | Role | Project attributes | Devices |
|---|---|---|---|
| asha.student | student | climate | dev-asha-laptop (BYOD, compliant), dev-asha-new (managed, never assessed) |
| ravi.researcher | researcher | genomics, climate | dev-ravi-laptop (managed, compliant), dev-ravi-phone (BYOD, compliant) |
| meera.researcher | researcher | climate | dev-meera-laptop (managed, **OS unpatched**) |
| kiran.admin | admin | none | dev-kiran-ws (managed, compliant) |
| lee.auditor | auditor | none | dev-lee-laptop (managed, compliant) |

Simulated networks (set via `X-Lab-Source-IP`): `10.10.x.x` managed campus, `10.20.x.x` campus Wi-Fi, `10.99.x.x` VPN, anything else external. The resource classification matrix and every rule are listed in [docs/POLICY_CATALOGUE.md](docs/POLICY_CATALOGUE.md).

## Demonstration scenarios (section 3.7)

| ID | Scenario | Outcome shown |
|---|---|---|
| S01 | Known user, compliant device, permitted action | permit, rule ZT-P-004 recorded |
| S02 | Unmanaged / non-compliant device | step-up on BYOD; deny of confidential data; non-compliant laptop limited to public data |
| S03 | Privileged administrative action | researcher denied; admin step-up; admin on Wi-Fi denied; admin on managed network with MFA allowed |
| S04 | Device becomes non-compliant mid-session | same token: 200, then 403 after the EDR-stopped report, then 200 after remediation |
| S05 | Risk rises above threshold | risk 0, then 45 (step-up), then 75 (deny, even with MFA) |
| S06 | Missing context input | never-assessed device denied (`MISSING_INPUT`); stale posture and PIP outage fail closed |
| S07 | Expired or revoked token | logout, expired token and admin revocation all rejected |
| S08 | Unauthorized policy modification | auditor denied, direct API call rejected and audited, database tampering makes the PDP fail closed |
| S09 | Same user, different resources | public, internal and confidential permitted; restricted denied from VPN |
| S10 | Bypassing the PEP | direct, forged, replayed and re-targeted assertions all rejected |
| S11 | Stolen token / replayed request (threat model) | token without device key useless; replayed proof rejected |

## Evaluation (research questions, section 3.8)

```bash
python evaluation/consistency.py --runs 30            # RQ1: accuracy/consistency over fresh labs
python evaluation/benchmark.py --mode inprocess       # RQ2: latency (no servers)
python evaluation/benchmark.py --mode http            # RQ2: latency over HTTP (run_all.py must be up)
python evaluation/sensitivity.py                      # RQ3: weight/threshold sensitivity
python evaluation/perimeter_comparison.py             # RQ4: implicit trust vs login-once perimeter
```

Raw CSVs, charts and environment details go to `evaluation/results/`. A write-up of the development run is in [docs/RESULTS.md](docs/RESULTS.md).

## Repository layout

```
config/policy.json          machine-readable policy (rules, resources, risk weights, thresholds)
ztna/common/                config, keys, JWT helpers, assertions, logging, db, transport
ztna/idp/                   identity provider
ztna/pip/                   device registry, posture, risk events
ztna/pdp/                   engine.py (pure decision), risk.py, policy_model.py, policy_store.py, app.py
ztna/pep/                   enforcement gateway
ztna/resources/             research_api.py, file_service.py
ztna/client/                reference client + posture agent
ztna/lab/                   setup, service wiring, scenarios
scripts/                    setup_lab, run_all, demo_scenarios, gen_policy_catalogue
evaluation/                 consistency, benchmark, sensitivity, perimeter comparison
tests/                      pytest suite (in-process lab with a controllable clock)
docs/                       architecture, policy catalogue, risk model, threat model, decision log, traceability, results
evidence/                   generated by demo_scenarios.py: results, decision records, sanitised logs
```

## Security notes and limitations

- **Laboratory prototype, not production-ready.** Services use the Werkzeug development server on loopback over plain HTTP. Any real deployment needs TLS 1.3 and mTLS between components (see docs/ARCHITECTURE.md section 5).
- Device posture is self-attested by a simulated agent, signed with the device key, without hardware attestation. Network location and risk events are simulated (`ZT_LAB_SIMULATION=true`). Set `ZT_LAB_SIMULATION=false` outside the lab.
- Replay caches are in-memory, so there should be one PEP process. Keys sit on disk with 0600 permissions (no HSM or KMS). Key rotation means rebuilding the lab.
- All policy thresholds are laboratory choices justified in docs/RISK_MODEL.md. They are not universal standards.
- See docs/THREAT_MODEL.md for residual risks.

## Academic integrity

This code was produced with AI assistance (Claude, Anthropic). The module's rules (section 1.2) require you to **declare that assistance** along with any external code. You are also expected to be able to explain and defend every design choice in the viva, and to show your own design, testing and analysis through meaningful commits and progress records. Treat this repository as a starting point to study, change and extend. Re-run all evaluations yourself and report only results you have reproduced.

## Project documents

The written deliverables live outside the repository as editable documents (export to Word/PDF from each):
the final report (all chapters and appendices A-G), the Stage 1-2 concept note and proposal with the
18-week plan, and the viva slide deck. Keep the exported copies with your submission.
