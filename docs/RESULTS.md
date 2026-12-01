# Evaluation results (prototype run, 22 Nov 2026)

These are the outputs of the scripts in `evaluation/` and `scripts/demo_scenarios.py` as run during development. **Re-run them on your own machine and report your own numbers.** Latency in particular depends on hardware. Raw data is in `evaluation/results/` and `evidence/`.

**Environment:** Python 3.13.18, Linux 6.18 x86_64, two vCPUs, all services on loopback, Werkzeug development server (threaded), SQLite in WAL mode, logging enabled. Dependency versions are in `requirements.txt`.

## RQ1 - Accuracy and consistency of request-level enforcement

*Method.* All 11 scenarios (55 checked steps) were run 30 times. Each run used a freshly built lab (new keys, passwords, TOTP seeds) and a random start time between 08:00 and 17:00 local. A step passes only when both the HTTP status and the PDP reason code match the expected value. The scenarios were also run once over real HTTP.

*Observed.* 1620/1620 step executions matched (100%) in-process (`consistency_summary.csv`). Over live HTTP, 11/11 scenarios and every step passed (`evidence/demo_results.md`).

*Interpretation.* The decision function is deterministic (`test_decide_is_deterministic`), so agreement here shows that enforcement is consistent **for the designed scenarios**. It does not show that the policy is correct for situations nobody designed a scenario for. Randomising the time of day and regenerating keys did not change any outcome.

## RQ2 - Performance cost of repeated authorization and step-up

*Method.* Client-observed latency for the same internal-dataset read under four conditions. n = 300 per condition after 10 warm-up requests (step-up n = 12 over HTTP because each needs a fresh TOTP time-step; n = 30 in-process). Over HTTP, the ZT condition used a fresh session every 40 requests so that the request-rate risk signal did not confound the results.

| Condition (HTTP, loopback) | mean ms | median | p95 | sd |
|---|---|---|---|---|
| direct resource (no gateway) | 2.18 | 2.12 | 2.56 | 0.30 |
| perimeter gateway (JWT check only) | 4.17 | 4.05 | 5.03 | 0.65 |
| Zero Trust PEP (full path) | 18.13 | 17.78 | 21.84 | 1.90 |
| step-up + retried request | 27.98 | 28.15 | 30.22 | 2.81 |
| PDP `decide()` alone (in-process, n = 3000) | 0.028 | 0.027 | 0.036 | 0.005 |

In-process, without HTTP, the same ordering held: 0.79 / 1.19 / 7.05 / 9.23 ms.

*Interpretation.* Continuous authorization added about 14 ms per request over the login-once gateway on loopback. Almost none of that is policy evaluation (about 0.03 ms). It comes from the four extra service round-trips per request (PIP key lookup, IdP introspection, PDP call, PDP-to-PIP posture and risk lookups) plus signature operations. Batching the PIP lookups, caching introspection for a few seconds, or co-locating the PDP with the PEP would reduce the cost, but each of those widens the window in which revocation or posture change goes unnoticed. That trade-off is worth discussing in the report. A step-up costs one extra round-trip pair (about 28 ms of machine time). The real usability cost is the human time to read and type the OTP, which this benchmark does not measure.

## RQ3 - Sensitivity of decisions to weights and thresholds

*Method.* One-at-a-time analysis over a synthetic factorial population of 2160 read requests (5 networks x 3 device states x MFA yes/no x 0/2/4 failed logins x day/night x 0/25/45 risk events x 4 sensitivity levels). Each weight was scaled x0.5 and x1.5, and a 5x5 threshold grid was evaluated (`sensitivity.py`, `sensitivity.png`).

*Observed.* Baseline outcomes: 297 permit, 173 step-up, 1690 deny. The network weights were the most influential (3.8% of decisions changed at x0.5, 3.1% at x1.5), followed by failed-login weight (3.3% at x0.5) and device non-compliance (2.0% at x0.5). Within plus or minus 5 points of the deny threshold, 2.5-2.6% of decisions changed. Moving the step-up threshold by plus or minus 5 points changed only about 0.7%. That is because the MFA-compensation rule (`satisfied_by_mfa_within_s`) absorbs much of the step-up band for users who have recently completed MFA. Posture age, session age and network-change weights showed 0% because the grid holds those signals constant. They are covered by unit tests instead.

*Interpretation.* Decisions are more sensitive to the deny threshold than to the step-up threshold, so the deny threshold deserves the most careful justification. The high deny share mainly reflects the grid design: two-thirds of combinations include a hostile condition. It does not mean the policy is unusable in practice.

## RQ4 - Implicit trust removed compared with a login-once perimeter model

*Method.* The same population was evaluated under a modelled perimeter rule (permit if the user is logged in and on a campus network or VPN) and under the Zero Trust policy (`perimeter_comparison.py`).

*Observed.* The perimeter permits 1296 requests (60%). Zero Trust denies or challenges 1037 of them (80%). The main reasons were risk at or above the deny threshold (480), unmanaged device (132), non-compliant device (132), risk step-up (92) and network not permitted for the sensitivity (90). Conversely, 66 requests that the perimeter blocks (off-campus) are permitted or offered step-up by Zero Trust, mostly public data. Mid-session changes (S04 posture, S05 risk, S07 revocation) change access in the Zero Trust model but have no effect in the perimeter model until the next login.

*Interpretation.* Zero Trust removes most of the implicit trust in this grid. Part of that reduction is intended friction (MFA prompts), not prevented attacks, so it should be weighed against the usability cost from RQ2.

## Threats to validity

- **Laboratory scale:** one host, loopback networking, a single PEP process, seven synthetic devices and five synthetic users. No concurrency or load testing was done.
- **Simulated inputs:** network location is simulated with a lab header, posture is self-reported by a simulated agent, and risk events are injected by a lab simulator. Real signals are noisier and correlated.
- **Synthetic population:** factor levels are equally weighted, so percentages describe the policy's behaviour over the grid, not real-world frequencies.
- **The scenarios are the designer's own:** they test intended behaviour. An independent penetration test was not performed, and no production readiness is claimed.
- **Timing:** the Werkzeug development server and Python overheads dominate latency. Absolute numbers will differ on other hardware. Only the relative ordering should be generalised, and cautiously.
