# Architecture

## 1. Logical Zero Trust architecture

The component names follow NIST SP 800-207: the Policy Decision Point (PDP) holds the policy engine and the policy administrator, the Policy Enforcement Point (PEP) is the gateway, and the IdP and PIP are policy information sources.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted zone (any network)"]
        C["Client + device key<br/>(ztna/client)"]
        A["Device posture agent<br/>(signed reports)"]
    end
    subgraph Control["Control plane"]
        IDP["Identity Provider<br/>:5001  ztna/idp"]
        PIP["Policy Information Point<br/>device registry, posture, risk events<br/>:5002  ztna/pip"]
        PDP["Policy Decision Point<br/>engine + signed policy store + decision log<br/>:5003  ztna/pdp"]
    end
    subgraph Data["Data plane"]
        PEP["Policy Enforcement Point<br/>gateway :8080  ztna/pep"]
        R1["Research Data API<br/>:5101"]
        R2["File Service<br/>:5102"]
    end
    C -- "login / step-up / refresh / logout" --> IDP
    A -- "posture report (device-signed JWT)" --> PIP
    C -- "every request: access token + device proof" --> PEP
    PEP -- "introspect session (service token)" --> IDP
    PEP -- "device public key (service token)" --> PIP
    PEP -- "decision request (service token)" --> PDP
    PDP -- "posture + risk events (service token)" --> PIP
    PEP -- "single-use signed assertion" --> R1
    PEP -- "single-use signed assertion" --> R2
    PEP -- "admin APIs via assertion" --> PDP
    PEP -- "session revocation via assertion" --> IDP
```

| Component | Responsibility | Key / credential it holds | Data store |
|---|---|---|---|
| IdP | Password + TOTP authentication, sessions, access/refresh tokens, revocation, subject attributes | `idp` Ed25519 (signs access tokens); AES-256 key for TOTP seeds | `idp.db` |
| PIP | Device registry (owner, managed, public key), posture from signed agent reports, risk events | none (verifies device and service signatures) | `pip.db` |
| PDP | Pure decision function (`engine.py`), risk score (`risk.py`), signed versioned policy (`policy_store.py`), decision log, policy administration | `pdp` Ed25519 (signs policy bundles, service tokens to PIP) | `pdp.db` |
| PEP | Request mapping, token and device-proof validation, introspection, enforcement, assertion minting | `pep` Ed25519 (assertions, service tokens); HMAC key for IP pseudonyms | in-memory replay cache |
| Research API / File Service | Protected resources; accept only valid single-use PEP assertions | PEP public key | `research.db`, `data/files/` |

Segmentation: each resource has its own address, its own catalogue entry and its own rules, and each service has its own database file. A resource checks that the assertion's `aud` names that resource and that `res`/`act` match the operation it is about to perform. An assertion issued for one dataset therefore cannot be replayed against another.

## 2. Request flow (protected request)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (user + device key)
    participant PEP
    participant IDP as IdP
    participant PIP
    participant PDP
    participant R as Resource
    C->>PEP: GET /research/datasets/ds-conf-003<br/>Authorization: Bearer AT, X-Device-Proof: DPoP-style JWT
    PEP->>PEP: map route -> (research-api, research:dataset:ds-conf-003, read)
    PEP->>PEP: verify AT (EdDSA sig, iss, aud, typ, exp)
    PEP->>PIP: device key for AT.did
    PEP->>PEP: verify proof (device key, htm, htu, ath=hash(AT), iat +-60s, jti unused)
    PEP->>IDP: introspect AT.sid (revoked? disabled? age?)
    IDP-->>PEP: subject role/attributes, session, failed logins
    PEP->>PDP: subject + device_id + resource + action + context (network, time, rate)
    PDP->>PDP: verify policy digest + signature
    PDP->>PIP: posture(device), risk events(subject, session)
    PDP->>PDP: decide() -> permit / step_up / deny + reason code
    PDP->>PDP: write decision record (fails -> no decision returned)
    PDP-->>PEP: outcome, reason_code, rule_id, risk_score, decision_id
    alt permit
        PEP->>R: request + X-ZT-Assertion (aud, htm, htu, res, act, decision_id, 30 s, single use)
        R->>R: verify assertion, replay cache
        R-->>PEP: 200 data
        PEP-->>C: 200 + X-ZT-Decision-ID
    else step_up
        PEP-->>C: 401 step_up_required (reason code)
        C->>IDP: POST /auth/step-up (TOTP)
        IDP-->>C: new AT with amr=[pwd,otp], mfa_time
        C->>PEP: retry
    else deny
        PEP-->>C: 403 access_denied (reason code, decision id)
    end
```

## 3. Trust boundaries

| # | Boundary | What changes | Control at the boundary |
|---|---|---|---|
| TB1 | Client -> PEP | untrusted network -> enforcement | short-lived signed AT + per-request device proof-of-possession; every request decided |
| TB2 | Client -> IdP | anonymous -> authenticated | scrypt passwords, generic errors, lockout, TOTP with reuse prevention, refresh rotation |
| TB3 | Device agent -> PIP | device claims -> posture data | device-signed, single-use reports; `managed`/`registered` set only by the registry |
| TB4 | PEP/PDP -> PIP/IdP internal APIs | service-to-service | Ed25519 service tokens with audience, 30 s lifetime, caller allow-list |
| TB5 | PEP -> resources | decision -> data access | single-use assertion bound to aud/method/path/resource/action |
| TB6 | Administrator -> policy store | user -> policy authority | admin role + managed device + campus/VPN + MFA <= 5 min + risk < 25; schema validation; signed versions; audit trail |
| TB7 | Storage | process memory -> disk | policy signed and re-verified per decision; TOTP seeds AES-GCM encrypted; private keys 0600 |

## 4. Token, session and key lifecycle

| Artefact | Created | Lifetime | Bound to | Invalidated by |
|---|---|---|---|---|
| Access token (`zt-at+jwt`, EdDSA) | login, step-up, refresh | 5 min | user, session `sid`, device `did`, `amr` | expiry; session revocation (checked every request) |
| Refresh token (opaque, SHA-256 stored) | login, refresh | 8 h, rotated on every use | session | rotation, logout, admin revoke, OTP failure limit |
| Session | login | 8 h max | user, device, login network | logout, admin revoke, account disabled, 5 failed OTPs, max age |
| Device proof (`zt-dpop+jwt`) | client, per request | +-60 s | method, path, access-token hash, device key | single use (`jti` replay cache) |
| PEP assertion (`zt-assert+jwt`) | PEP on permit | 30 s | resource service, method, upstream path, resource, action, decision | single use at the resource |
| Service token (`zt-svc+jwt`) | caller, per call | 30 s | issuer, audience | expiry |
| Ed25519 service keys | `setup_lab.py` | until lab rebuilt | component | re-run setup (rotation = rebuild in this prototype) |
| Policy version | admin PUT via PEP | until superseded | SHA-256 digest + PDP signature | new version; tampering -> fail closed |

## 5. Deployment assumptions (laboratory)

- All six services run on one host and bind to `127.0.0.1`. Ports are set in `.env`.
- Traffic between components is plain HTTP on loopback. **In any real deployment, every hop must be TLS 1.3 and the internal hops mTLS.** Message-level signatures (service tokens, assertions, proofs) protect integrity and origin but not confidentiality.
- `X-Lab-Source-IP` lets a loopback client simulate other networks. It is honoured only when `ZT_LAB_SIMULATION=true` and the real peer is loopback. Set it to `false` outside the lab.
- The Werkzeug development server is used. A production WSGI server and a shared replay cache (e.g. Redis) would be needed to run more than one PEP process.
