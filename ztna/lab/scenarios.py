"""The minimum demonstration scenarios of section 3.7 (plus token theft).

The same scenario code runs:
  * in-process from pytest (tests/test_scenarios.py) with a controllable clock
  * over real HTTP against the running services (scripts/demo_scenarios.py)

Each scenario returns a structured record of every step: expected vs actual
HTTP status and reason code, plus the PDP decision id so the matching
decision record can be pulled from the log as evidence.
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..client.zt_client import ZTClient
from ..common import assertion as zassert
from ..common import keys, otp, tokens
from ..common.config import Settings
from ..common.transport import Response, ServiceClient

CAMPUS = "10.10.4.20"      # campus_managed
CAMPUS_WIFI = "10.20.8.33"  # campus_wifi
VPN = "10.99.0.15"          # vpn
EXTERNAL = "203.0.113.50"   # external (TEST-NET-3 documentation range)
COMPLIANT = {"os": "ubuntu-24.04", "os_patched": True, "disk_encrypted": True, "firewall_on": True,
             "edr_running": True}


@dataclass
class Step:
    name: str
    expected_status: int
    expected_reason: str | None
    status: int
    reason: str | None
    decision_id: str | None
    passed: bool
    decision: dict | None = None


@dataclass
class ScenarioResult:
    sid: str
    title: str
    expected: str
    steps: list[Step] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.steps) and all(s.passed for s in self.steps)


class ScenarioEnv:
    def __init__(self, settings: Settings, clients: dict[str, ServiceClient], creds: dict, *,
                 advance: Callable[[float], None] | None = None,
                 pdp_pip_client: ServiceClient | None = None):
        self.pdp_pip_client = pdp_pip_client
        self.settings = settings
        self.clients = clients
        self.creds = creds
        self.advance = advance
        self.clock = settings.clock
        self._otp_steps: dict[str, int] = {}

    # ---------------------------------------------------------------- actors
    def client(self, username: str, device_id: str, ip: str = CAMPUS) -> ZTClient:
        return ZTClient(idp=self.clients["idp"], pep=self.clients["pep"], device_id=device_id,
                        device_key=Path(self.creds["devices"][device_id]["key_file"]), clock=self.clock,
                        source_ip=ip)

    def login(self, username: str, device_id: str, ip: str = CAMPUS) -> ZTClient:
        c = self.client(username, device_id, ip)
        r = c.login(username, self.creds["users"][username]["password"])
        if r.status != 200:
            raise RuntimeError(f"login failed for {username}: {r.status} {r.body[:200]!r}")
        return c

    def next_otp(self, username: str) -> str:
        """TOTP code for a time-step this user has not used yet (waits if both
        the current and next steps are already spent - the IdP rejects reuse)."""
        seed = self.creds["users"][username]["totp_seed"]
        for _ in range(3):
            cur = int(self.clock()) // otp.STEP_S
            last = self._otp_steps.get(username, -1)
            for step in (cur, cur + 1):
                if step > last:
                    self._otp_steps[username] = step
                    return otp.generate(seed, step * otp.STEP_S)
            if self.advance:
                self.advance(otp.STEP_S)
            else:
                time.sleep(otp.STEP_S - (self.clock() % otp.STEP_S) + 0.5)
        raise RuntimeError("could not obtain a fresh OTP step")

    def mfa(self, c: ZTClient, username: str) -> Response:
        # A step may already have been spent by an earlier run against the same
        # IdP; in that case move on to the next unused step.
        for _ in range(3):
            r = c.step_up(code=self.next_otp(username))
            if r.status == 200:
                return r
        return r

    def report_posture(self, c: ZTClient, **changes) -> Response:
        return c.report_posture(self.clients["pip"], {**COMPLIANT, **changes})

    def risk_event(self, subject: str, sid: str | None, kind: str, severity: int) -> Response:
        tok = tokens.issue_service_token(keys.load_private(self.settings.keys_dir, "simulator"),
                                         iss="zt-simulator", aud="zt-pip", clock=self.clock)
        return self.clients["pip"].post("/lab/risk-events", json={
            "subject": subject, "sid": sid, "kind": kind, "severity": severity,
        }, headers={tokens.SERVICE_TOKEN_HEADER: tok})

    def refresh_all_posture(self) -> None:
        """Simulated device agents: every assessed device reports current posture."""
        for device_id, info in self.creds["devices"].items():
            if device_id == "dev-asha-new":
                continue  # deliberately never assessed (missing-input scenario)
            posture = dict(COMPLIANT)
            if device_id == "dev-meera-laptop":
                posture["os_patched"] = False
            ZTClient(idp=self.clients["idp"], pep=self.clients["pep"], device_id=device_id,
                     device_key=Path(info["key_file"]), clock=self.clock).report_posture(self.clients["pip"], posture)

    # --------------------------------------------------------------- evidence
    def decision(self, decision_id: str | None) -> dict | None:
        if not decision_id:
            return None
        con = sqlite3.connect(self.settings.data_dir / "pdp.db")
        con.row_factory = sqlite3.Row
        try:
            row = con.execute(
                "SELECT decision_id, ts_iso, subject_id, role, device_id, resource, action, network, risk_score,"
                " risk_components, policy_version, rule_id, outcome, reason_code, evaluation FROM decisions"
                " WHERE decision_id=?",
                (decision_id,),
            ).fetchone()
        finally:
            con.close()
        if not row:
            return None
        d = dict(row)
        d["risk_components"] = json.loads(d["risk_components"] or "{}")
        d["missing_inputs"] = json.loads(d.pop("evaluation") or "{}").get("missing_inputs", [])
        return d

    def check(self, res: ScenarioResult, name: str, r: Response, status: int, reason: str | None = None) -> Step:
        body = r.json() or {}
        got_reason = body.get("reason_code") if isinstance(body, dict) else None
        dec_id = (body.get("decision_id") if isinstance(body, dict) else None) or r.headers.get("X-ZT-Decision-ID")
        ok = r.status == status and (reason is None or got_reason == reason)
        step = Step(name, status, reason, r.status, got_reason, dec_id, ok, self.decision(dec_id))
        res.steps.append(step)
        return step

    def manual(self, res: ScenarioResult, name: str, ok: bool, detail: str) -> None:
        res.steps.append(Step(name, 0, None, 0, detail, None, ok))


# ============================================================== scenarios
def s01_permit(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S01", "Known user, compliant device, permitted action",
                         "Permit with policy and reason recorded")
    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    st = env.check(res, "researcher reads internal dataset from managed laptop on campus",
                   c.get("/research/datasets/ds-int-002"), 200)
    rec = st.decision or {}
    env.manual(res, "decision record holds rule, reason code and policy version",
               rec.get("outcome") == "permit" and rec.get("rule_id") == "ZT-P-004"
               and rec.get("reason_code") == "POLICY_SATISFIED" and rec.get("policy_version") is not None,
               f"rule={rec.get('rule_id')} reason={rec.get('reason_code')} v={rec.get('policy_version')}")
    return res


def s02_unmanaged_noncompliant(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S02", "Known user, unmanaged or non-compliant device", "Deny or step-up according to policy")
    phone = env.login("ravi.researcher", "dev-ravi-phone", CAMPUS_WIFI)
    env.check(res, "unmanaged phone -> internal dataset requires step-up", phone.get("/research/datasets/ds-int-002"),
              401, "UNMANAGED_DEVICE_REQUIRES_MFA")
    env.mfa(phone, "ravi.researcher")
    env.check(res, "after MFA -> internal dataset permitted", phone.get("/research/datasets/ds-int-002"), 200)
    env.check(res, "unmanaged phone -> confidential dataset denied even with MFA",
              phone.get("/research/datasets/ds-conf-003"), 403, "DEVICE_UNMANAGED")
    meera = env.login("meera.researcher", "dev-meera-laptop", CAMPUS)
    env.check(res, "non-compliant laptop (unpatched OS) -> internal dataset denied",
              meera.get("/research/datasets/ds-int-002"), 403, "DEVICE_NONCOMPLIANT")
    env.check(res, "non-compliant laptop -> public dataset still permitted",
              meera.get("/research/datasets/ds-pub-001"), 200)
    return res


def s03_privileged_action(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S03", "User attempts privileged administrative action",
                         "Deny unless explicit administrative attributes and conditions are satisfied")
    ravi = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    env.mfa(ravi, "ravi.researcher")
    env.check(res, "researcher (with MFA) reads policy store -> denied", ravi.get("/admin/policy"), 403,
              "NO_MATCHING_RULE")
    admin_wifi = env.login("darshan.admin", "dev-darshan-ws", CAMPUS_WIFI)
    env.check(res, "admin without MFA -> step-up required", admin_wifi.get("/admin/policy"), 401, "MFA_REQUIRED")
    env.mfa(admin_wifi, "darshan.admin")
    env.check(res, "admin with MFA reads policy from campus Wi-Fi -> permitted", admin_wifi.get("/admin/policy"), 200)
    pol = (admin_wifi.get("/admin/policy").json() or {}).get("policy")
    env.check(res, "admin changes policy from campus Wi-Fi -> denied (network)",
              admin_wifi.put("/admin/policy", json={"policy": pol, "comment": "S03 attempt from Wi-Fi"}),
              403, "NETWORK_NOT_PERMITTED")
    admin = env.login("darshan.admin", "dev-darshan-ws", CAMPUS)
    env.mfa(admin, "darshan.admin")
    pol = dict(pol or {})
    pol["description"] = (pol.get("description") or "") + " [reviewed]"
    env.check(res, "admin, managed workstation, managed network, fresh MFA -> policy change applied",
              admin.put("/admin/policy", json={"policy": pol, "comment": "S03 approved description update"}), 200)
    return res


def s04_posture_change(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S04", "Device becomes non-compliant during session",
                         "Next protected request is denied or restricted")
    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    env.check(res, "compliant -> internal dataset permitted", c.get("/research/datasets/ds-int-002"), 200)
    r = env.report_posture(c, edr_running=False)
    env.manual(res, "device agent reports EDR stopped (signed posture report accepted)",
               r.status == 200 and (r.json() or {}).get("compliant") is False, f"pip status {r.status}")
    env.check(res, "same session, same token -> internal dataset now denied",
              c.get("/research/datasets/ds-int-002"), 403, "DEVICE_NONCOMPLIANT")
    env.check(res, "access restricted, not removed: public dataset still permitted",
              c.get("/research/datasets/ds-pub-001"), 200)
    env.report_posture(c)
    env.check(res, "posture remediated -> internal dataset permitted again (no new login)",
              c.get("/research/datasets/ds-int-002"), 200)
    return res


def s05_risk_increase(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S05", "Risk score increases above threshold", "Access changes to step-up or deny")
    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    st = env.check(res, "baseline: low risk -> internal dataset permitted", c.get("/research/datasets/ds-int-002"), 200)
    base = (st.decision or {}).get("risk_score")
    env.risk_event("u-2001", c.session_id, "impossible_travel", 45)
    st = env.check(res, "impossible-travel signal (+45) -> step-up required", c.get("/research/datasets/ds-int-002"),
                   401, "RISK_REQUIRES_STEP_UP")
    mid = (st.decision or {}).get("risk_score")
    env.mfa(c, "ravi.researcher")
    env.check(res, "after MFA, elevated-but-below-deny risk accepted", c.get("/research/datasets/ds-int-002"), 200)
    env.risk_event("u-2001", c.session_id, "threat_intel_ip", 30)
    st = env.check(res, "threat-intel signal (+30) pushes risk over deny threshold -> denied despite MFA",
                   c.get("/research/datasets/ds-int-002"), 403, "RISK_ABOVE_DENY_THRESHOLD")
    res.notes.append(f"risk score: baseline={base} after_event1={mid} after_event2={(st.decision or {}).get('risk_score')}")
    return res


def s06_missing_input(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S06", "Missing context input", "Default deny; fail-closed behaviour recorded")
    c = env.login("asha.student", "dev-asha-new", CAMPUS)
    st = env.check(res, "device never assessed (no posture) -> even public data denied",
                   c.get("/research/datasets/ds-pub-001"), 403, "MISSING_INPUT")
    missing = (st.decision or {}).get("missing_inputs", [])
    env.manual(res, "decision record names the missing inputs", "device.last_assessed" in missing,
               "missing=" + ",".join(missing))
    if env.advance:  # stale posture (needs a controllable clock)
        ravi = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
        env.advance(env.settings.access_token_ttl_s + 650)  # > 900 s since the last posture report
        ravi.refresh()  # new access token; the posture is still old
        env.check(res, "posture report older than 15 min -> denied", ravi.get("/research/datasets/ds-pub-001"), 403,
                  "STALE_POSTURE")
    if env.pdp_pip_client is not None:  # outage of the information point (in-process only)
        ravi = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
        env.report_posture(ravi)
        env.pdp_pip_client.available = False
        try:
            env.check(res, "PIP unreachable from PDP -> fail closed", ravi.get("/research/datasets/ds-pub-001"),
                      403, "CONTEXT_SOURCE_UNAVAILABLE")
        finally:
            env.pdp_pip_client.available = True
    return res


def s07_expired_revoked(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S07", "Expired or revoked token", "Protected resource rejects request")
    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    env.check(res, "valid token -> permitted", c.get("/research/datasets/ds-pub-001"), 200)
    old = c.access_token
    c.logout()
    env.check(res, "after logout, old access token -> rejected (server-side revocation)",
              c.get("/research/datasets/ds-pub-001", token=old), 401, "SESSION_REVOKED")
    # expired token
    c2 = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    if env.advance:
        env.advance(env.settings.access_token_ttl_s + 10)
        env.check(res, "access token past its 5-minute lifetime -> rejected", c2.get("/research/datasets/ds-pub-001"),
                  401, "TOKEN_EXPIRED")
    else:
        claims = tokens.unverified_claims(c2.access_token)
        claims.update(iat=int(env.clock()) - 900, exp=int(env.clock()) - 600, jti=tokens.new_id())
        expired = tokens.sign(keys.load_private(env.settings.keys_dir, "idp"), claims, typ="zt-at+jwt")
        env.check(res, "correctly signed token whose exp is 10 minutes in the past -> rejected",
                  c2.get("/research/datasets/ds-pub-001", token=expired), 401, "TOKEN_EXPIRED")
    # administrative revocation
    asha = env.login("asha.student", "dev-asha-laptop", CAMPUS)
    env.check(res, "student session active -> public dataset permitted", asha.get("/research/datasets/ds-pub-001"), 200)
    admin = env.login("darshan.admin", "dev-darshan-ws", CAMPUS)
    env.mfa(admin, "darshan.admin")
    env.check(res, "admin revokes the student's session", admin.request("POST", f"/admin/sessions/{asha.session_id}/revoke"),
              200)
    env.check(res, "revoked session -> rejected on next request", asha.get("/research/datasets/ds-pub-001"), 401,
              "SESSION_REVOKED")
    return res


def s08_policy_tamper(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S08", "Policy is modified without authorization", "Change rejected and event logged")
    lee = env.login("lee.auditor", "dev-lee-laptop", CAMPUS)
    env.mfa(lee, "lee.auditor")
    pol_resp = lee.get("/admin/policy")
    env.check(res, "auditor (MFA) may read the policy", pol_resp, 200)
    pol = (pol_resp.json() or {}).get("policy")
    env.check(res, "auditor attempts to change the policy -> denied",
              lee.put("/admin/policy", json={"policy": pol, "comment": "unauthorised"}), 403, "NO_MATCHING_RULE")
    direct = env.clients["pdp"].put("/admin/policy", json={"policy": pol, "comment": "direct write"})
    env.manual(res, "direct PUT to PDP admin API without PEP assertion -> 401", direct.status == 401,
               f"status {direct.status}")
    con = sqlite3.connect(env.settings.data_dir / "pdp.db")
    audit = con.execute("SELECT result, reason FROM policy_audit ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    env.manual(res, "rejected change written to policy audit trail", audit is not None and audit[0] == "rejected",
               f"audit={audit}")
    # tamper with the stored policy directly in the database
    con = sqlite3.connect(env.settings.data_dir / "pdp.db")
    original = con.execute("SELECT version, content FROM policies WHERE active=1").fetchone()
    tampered = json.loads(original[1])
    for rule in tampered["rules"]:
        if rule["id"] == "ZT-P-006":
            rule["conditions"] = []  # attacker removes all conditions on confidential data
    con.execute("UPDATE policies SET content=? WHERE version=?", (json.dumps(tampered), original[0]))
    con.commit()
    con.close()
    ravi = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    env.check(res, "policy row edited in the database -> PDP fails closed", ravi.get("/research/datasets/ds-pub-001"),
              403, "POLICY_INTEGRITY_FAILURE")
    con = sqlite3.connect(env.settings.data_dir / "pdp.db")
    con.execute("UPDATE policies SET content=? WHERE version=?", (original[1], original[0]))
    con.commit()
    con.close()
    env.check(res, "original policy restored -> service resumes", ravi.get("/research/datasets/ds-pub-001"), 200)
    return res


def s09_resource_sensitivity(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S09", "Different resources requested by same user",
                         "Different decisions prove resource-sensitive policy")
    c = env.login("ravi.researcher", "dev-ravi-laptop", VPN)
    env.mfa(c, "ravi.researcher")
    env.check(res, "VPN: public dataset -> permit", c.get("/research/datasets/ds-pub-001"), 200)
    env.check(res, "VPN: internal dataset -> permit", c.get("/research/datasets/ds-int-002"), 200)
    env.check(res, "VPN: confidential dataset (climate member, MFA) -> permit",
              c.get("/research/datasets/ds-conf-003"), 200)
    env.check(res, "VPN: restricted dataset -> deny (managed campus network only)",
              c.get("/research/datasets/ds-res-004"), 403, "NETWORK_NOT_PERMITTED")
    env.check(res, "VPN: upload to climate project folder -> permit",
              c.put("/files/climate/s09-upload.txt", data=b"S09 synthetic upload\n"), 201)
    env.check(res, "VPN: download from genomics (restricted) folder -> deny",
              c.get("/files/genomics/cohort-manifest.csv"), 403, "NETWORK_NOT_PERMITTED")
    asha = env.login("asha.student", "dev-asha-laptop", CAMPUS)
    env.check(res, "contrast - student requesting the confidential dataset: deny (no rule for role)",
              asha.get("/research/datasets/ds-conf-003"), 403, "NO_MATCHING_RULE")
    return res


def s10_bypass(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S10", "Attempted direct access bypassing enforcement point",
                         "Resource rejects or cannot service the request")
    research, files = env.clients["research-api"], env.clients["file-service"]
    r = research.get("/datasets/ds-conf-003")
    env.manual(res, "direct call to Research API with no assertion -> 401", r.status == 401, f"status {r.status}")
    r = files.get("/files/genomics/cohort-manifest.csv")
    env.manual(res, "direct call to File Service with no assertion -> 401", r.status == 401, f"status {r.status}")
    rogue = Ed25519PrivateKey.generate()
    forged = zassert.issue(rogue, audience="research-api", subject="u-2001", role="researcher",
                           resource="research:dataset:ds-conf-003", action="read", method="GET",
                           path="/datasets/ds-conf-003", decision_id="d-forged", clock=env.clock)
    r = research.get("/datasets/ds-conf-003", headers={zassert.ASSERTION_HEADER: forged})
    env.manual(res, "forged assertion (attacker key) -> 401", r.status == 401, f"status {r.status}")
    pep_key = keys.load_private(env.settings.keys_dir, "pep")
    captured = zassert.issue(pep_key, audience="research-api", subject="u-2001", role="researcher",
                             resource="research:dataset:ds-pub-001", action="read", method="GET",
                             path="/datasets/ds-pub-001", decision_id="d-captured", clock=env.clock)
    first = research.get("/datasets/ds-pub-001", headers={zassert.ASSERTION_HEADER: captured})
    second = research.get("/datasets/ds-pub-001", headers={zassert.ASSERTION_HEADER: captured})
    env.manual(res, "genuine assertion accepted once, replay rejected", first.status == 200 and second.status == 401,
               f"first {first.status}, replay {second.status}")
    r = research.get("/datasets/ds-conf-003", headers={zassert.ASSERTION_HEADER: tokens.sign(pep_key, {
        **tokens.unverified_claims(captured), "jti": tokens.new_id()}, typ=zassert.ASSERTION_TYP)})
    env.manual(res, "assertion for public dataset reused for confidential path -> 401", r.status == 401,
               f"status {r.status}")
    return res


def s11_token_theft(env: ScenarioEnv) -> ScenarioResult:
    res = ScenarioResult("S11", "Stolen token and replayed request (threat model)",
                         "Token alone is useless; replayed proofs rejected")
    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    stolen = c.access_token
    attacker = env.client("asha.student", "dev-asha-laptop", EXTERNAL)
    env.check(res, "stolen token, no device proof -> 401",
              attacker.get("/research/datasets/ds-int-002", token=stolen, with_proof=False), 401, "PROOF_MISSING")
    env.check(res, "stolen token + proof signed by attacker's own device key -> 401",
              attacker.get("/research/datasets/ds-int-002", token=stolen), 401, "PROOF_BAD_SIGNATURE")
    path = "/research/datasets/ds-int-002"
    proof = c.proof("GET", path)
    h = {"X-Device-Proof": proof, "Authorization": f"Bearer {stolen}", "X-Lab-Source-IP": CAMPUS}
    env.check(res, "captured request (token + proof) first use -> permitted", env.clients["pep"].get(path, headers=h), 200)
    env.check(res, "identical request replayed -> 401", env.clients["pep"].get(path, headers=h), 401, "PROOF_REPLAYED")
    other = c.proof("GET", "/research/datasets/ds-pub-001")
    h2 = {**h, "X-Device-Proof": other}
    env.check(res, "proof for one path reused on another -> 401", env.clients["pep"].get(path, headers=h2), 401,
              "PROOF_REQUEST_MISMATCH")
    return res


ALL_SCENARIOS = [s01_permit, s02_unmanaged_noncompliant, s03_privileged_action, s04_posture_change,
                 s05_risk_increase, s06_missing_input, s07_expired_revoked, s08_policy_tamper,
                 s09_resource_sensitivity, s10_bypass, s11_token_theft]
