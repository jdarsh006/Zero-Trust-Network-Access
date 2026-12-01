# Perimeter (login-once) vs Zero Trust - synthetic population

Population: 2160 read requests (factorial grid, see evaluation/population.py).

| Perimeter \ Zero Trust | permit | step_up | deny |
|---|---|---|---|
| permit | 259 | 145 | 892 |
| deny | 38 | 28 | 798 |

- Requests the perimeter permits: 1296 (60.0%).
- Of those, Zero Trust denies or challenges 1037 (80.0%) - implicit-trust exposures removed.
- Requests outside the perimeter that Zero Trust permits or offers step-up for: 66 (public data stays reachable off-campus without opening the network).

## Why Zero Trust withheld access that the perimeter would grant (reason codes)

| Reason code | Requests |
|---|---|
| RISK_ABOVE_DENY_THRESHOLD | 480 |
| DEVICE_UNMANAGED | 132 |
| DEVICE_NONCOMPLIANT | 132 |
| RISK_REQUIRES_STEP_UP | 92 |
| NETWORK_NOT_PERMITTED | 90 |
| OUTSIDE_PERMITTED_WINDOW | 46 |
| UNMANAGED_DEVICE_REQUIRES_MFA | 33 |
| MFA_REQUIRED | 20 |
| RISK_TOO_HIGH_FOR_RESTRICTED | 12 |

## Exposures by condition

- **device**: managed_compliant=274, managed_noncompliant=408, unmanaged_compliant=355
- **mfa**: fresh=446, none=591
- **time**: day=492, night=545
- **risk_event**: 0=287, 25=349, 45=401
- **resource**: research:dataset:ds-conf-003=307, research:dataset:ds-int-002=222, research:dataset:ds-pub-001=187, research:dataset:ds-res-004=321

Limitation: the perimeter is a simplified model and the grid weights every condition equally; percentages describe policy behaviour over the grid, not real-world prevalence.
