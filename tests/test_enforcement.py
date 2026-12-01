"""PEP, resource and policy-administration security tests."""
import json
import sqlite3

from ztna.common import tokens
from ztna.lab.scenarios import CAMPUS


def ravi(lab, ip=CAMPUS, mfa=False):
    c = lab.login("ravi.researcher", "dev-ravi-laptop", ip)
    if mfa:
        lab.mfa(c, "ravi.researcher")
    return c


def test_every_request_is_evaluated(lab):
    """Z-FR-04: N requests in one session -> N decision records."""
    c = ravi(lab)
    con = sqlite3.connect(lab.settings.data_dir / "pdp.db")
    before = con.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    for _ in range(5):
        assert c.get("/research/datasets/ds-pub-001").status == 200
    after = con.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    con.close()
    assert after - before == 5


def test_unmapped_route_default_denied_and_logged(lab):
    c = ravi(lab)
    r = c.get("/research/export-everything")
    assert r.status == 403 and r.json()["reason_code"] == "UNKNOWN_RESOURCE"
    assert lab.decision(r.json()["decision_id"])["resource"].startswith("unmapped:")


def test_unknown_method_on_known_resource(lab):
    c = ravi(lab)
    r = c.request("PATCH", "/research/datasets/ds-pub-001")
    assert r.status == 403


def test_write_requires_mfa_then_succeeds(lab):
    c = ravi(lab)
    r = c.put("/research/datasets/ds-int-002", json={"content": {"items": []}})
    assert r.status == 401 and r.json()["reason_code"] == "MFA_REQUIRED"
    lab.mfa(c, "ravi.researcher")
    assert c.put("/research/datasets/ds-int-002", json={"content": {"items": []}}).status == 200


def test_file_upload_download_integrity(lab):
    c = ravi(lab, mfa=True)
    payload = b"synthetic,data\n1,2\n"
    up = c.put("/files/climate/t.csv", data=payload)
    assert up.status == 201
    down = c.get("/files/climate/t.csv")
    assert down.body == payload and down.headers["X-Content-SHA256"] == up.json()["sha256"]


def test_path_traversal_not_routable(lab):
    c = ravi(lab, mfa=True)
    for path in ("/files/climate/..%2f..%2fkeys", "/files/climate/../../keys/pep_private.pem"):
        r = c.get(path)
        assert r.status in (401, 403, 404) and b"PRIVATE KEY" not in r.body


def test_device_proof_required_and_bound(lab):
    c = ravi(lab)
    r = c.get("/research/datasets/ds-pub-001", with_proof=False)
    assert r.status == 401 and r.json()["reason_code"] == "PROOF_MISSING"
    proof = c.proof("GET", "/research/datasets/ds-pub-001")
    lab.fake_clock.advance(lab.settings.proof_max_skew_s + 5)
    r = lab.clients["pep"].get("/research/datasets/ds-pub-001", headers={
        "Authorization": f"Bearer {c.access_token}", "X-Device-Proof": proof})
    assert r.status == 401 and r.json()["reason_code"] == "PROOF_STALE"


def test_proof_bound_to_access_token(lab):
    c = ravi(lab)
    other = lab.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    proof = c.proof("GET", "/research/datasets/ds-pub-001", token=c.access_token)
    r = lab.clients["pep"].get("/research/datasets/ds-pub-001", headers={
        "Authorization": f"Bearer {other.access_token}", "X-Device-Proof": proof})
    assert r.json()["reason_code"] == "PROOF_TOKEN_MISMATCH"


def test_policy_update_with_invalid_schema_rejected(lab):
    admin = lab.login("darshan.admin", "dev-darshan-ws", CAMPUS)
    lab.mfa(admin, "darshan.admin")
    bad = {"policy_id": "x", "thresholds": {}, "risk": {}, "resources": {}, "rules": []}
    r = admin.put("/admin/policy", json={"policy": bad, "comment": "broken"})
    assert r.status == 422
    assert admin.get("/admin/policy").json()["version"] == 1


def test_policy_change_takes_effect_and_is_audited(lab):
    admin = lab.login("darshan.admin", "dev-darshan-ws", CAMPUS)
    lab.mfa(admin, "darshan.admin")
    pol = admin.get("/admin/policy").json()["policy"]
    for rule in pol["rules"]:
        if rule["id"] == "ZT-P-002":
            rule["match"]["roles"] = ["researcher", "admin", "auditor"]  # remove students from public data
    r = admin.put("/admin/policy", json={"policy": pol, "comment": "students lose public dataset access"})
    assert r.status == 200 and r.json()["version"] == 2
    asha = lab.login("asha.student", "dev-asha-laptop", CAMPUS)
    assert asha.get("/research/datasets/ds-pub-001").json()["reason_code"] == "NO_MATCHING_RULE"
    con = sqlite3.connect(lab.settings.data_dir / "pdp.db")
    row = con.execute("SELECT actor, result, new_version FROM policy_audit ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    assert row == ("u-3001", "applied", 2)


def test_policy_signature_tamper_detected(lab):
    con = sqlite3.connect(lab.settings.data_dir / "pdp.db")
    content = con.execute("SELECT content FROM policies WHERE active=1").fetchone()[0]
    import hashlib
    tampered = content.replace('"step_up":40', '"step_up":99')
    con.execute("UPDATE policies SET content=?, sha256=? WHERE active=1",
                (tampered, hashlib.sha256(tampered.encode()).hexdigest()))
    con.commit()
    con.close()
    c = ravi(lab)
    assert c.get("/research/datasets/ds-pub-001").json()["reason_code"] == "POLICY_INTEGRITY_FAILURE"


def test_pdp_requires_service_token(lab):
    r = lab.clients["pdp"].post("/v1/decide", json={"resource": "research:catalog", "action": "list"})
    assert r.status == 401


def test_pdp_outage_fails_closed(lab):
    c = ravi(lab)
    lab.clients["pdp"].available = False
    try:
        r = c.get("/research/datasets/ds-pub-001")
    finally:
        lab.clients["pdp"].available = True
    assert r.status == 503 and r.json()["reason_code"] == "PDP_UNAVAILABLE"


def test_posture_report_forgery_rejected(lab):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ztna.client.zt_client import ZTClient
    forger = ZTClient(idp=lab.clients["idp"], pep=lab.clients["pep"], device_id="dev-meera-laptop",
                      device_key=Ed25519PrivateKey.generate(), clock=lab.clock)
    r = forger.report_posture(lab.clients["pip"], {"os_patched": True, "disk_encrypted": True,
                                                   "firewall_on": True, "edr_running": True})
    assert r.status == 401


def test_lab_risk_injection_requires_simulator_key(lab):
    r = lab.clients["pip"].post("/lab/risk-events", json={"subject": "u-2001", "kind": "custom", "severity": 90})
    assert r.status == 401


def test_decision_log_contains_no_secrets(lab):
    c = ravi(lab, mfa=True)
    c.get("/research/datasets/ds-conf-003")
    secrets_ = [c.access_token, c.refresh_token, c.session_id, CAMPUS,
                lab.creds["users"]["ravi.researcher"]["password"]]
    db_text = (lab.settings.data_dir / "pdp.db").read_bytes()
    logs = "".join(p.read_text() for p in lab.settings.logs_dir.glob("*.jsonl"))
    for s in secrets_:
        assert s.encode() not in db_text
        assert s not in logs


def test_decision_record_schema(lab):
    c = ravi(lab)
    r = c.get("/research/datasets/ds-int-002")
    con = sqlite3.connect(lab.settings.data_dir / "pdp.db")
    con.row_factory = sqlite3.Row
    row = dict(con.execute("SELECT * FROM decisions WHERE decision_id=?",
                           (r.headers["X-ZT-Decision-ID"],)).fetchone())
    con.close()
    for col in ("ts_iso", "subject_id", "device_id", "resource", "action", "network", "risk_score",
                "policy_version", "policy_sha256", "rule_id", "outcome", "reason_code"):
        assert row[col] is not None, col
    inputs = json.loads(row["inputs"])
    assert inputs["context"]["source_ip_hash"] and "source_ip" not in inputs["context"]


def test_security_log_redacts_sensitive_keys(tmp_path):
    from ztna.common.seclog import SecurityLogger
    log = SecurityLogger("t", tmp_path / "t.jsonl", lambda: 0.0)
    log.event("X", result="ok", password="p@ss", access_token="abc", nested={"otp": "123456", "fine": 1})
    rec = log.read_all()[0]["details"]
    assert rec["password"] == rec["access_token"] == rec["nested"]["otp"] == "[REDACTED]"
    assert rec["nested"]["fine"] == 1


def test_assertion_wrong_audience_rejected(lab):
    from ztna.common import assertion as za
    from ztna.common import keys
    tok = za.issue(keys.load_private(lab.settings.keys_dir, "pep"), audience="file-service", subject="u-2001",
                   role="researcher", resource="research:dataset:ds-pub-001", action="read", method="GET",
                   path="/datasets/ds-pub-001", decision_id="d-x", clock=lab.clock)
    r = lab.clients["research-api"].get("/datasets/ds-pub-001", headers={za.ASSERTION_HEADER: tok})
    assert r.status == 401


def test_expired_assertion_rejected(lab):
    from ztna.common import assertion as za
    from ztna.common import keys
    tok = za.issue(keys.load_private(lab.settings.keys_dir, "pep"), audience="research-api", subject="u-2001",
                   role="researcher", resource="research:dataset:ds-pub-001", action="read", method="GET",
                   path="/datasets/ds-pub-001", decision_id="d-x", clock=lab.clock)
    lab.fake_clock.advance(60)
    r = lab.clients["research-api"].get("/datasets/ds-pub-001", headers={za.ASSERTION_HEADER: tok})
    assert r.status == 401


def test_token_with_wrong_type_rejected(lab):
    """An assertion or posture JWT must never be usable as an access token."""
    c = ravi(lab)
    claims = tokens.unverified_claims(c.access_token)
    from ztna.common import keys
    wrong = tokens.sign(keys.load_private(lab.settings.keys_dir, "idp"), claims, typ="JWT")
    r = c.get("/research/datasets/ds-pub-001", token=wrong)
    assert r.json()["reason_code"] == "TOKEN_WRONG_TYPE"


def test_decision_logging_failure_fails_closed(lab):
    """Threat: logging failure. If the PDP cannot write its decision record,
    no permit is issued (the decision is never returned to the PEP)."""
    c = ravi(lab)
    assert c.get("/research/datasets/ds-pub-001").status == 200
    pdp_db = lab.stack.apps["pdp"].config["DB"]
    pdp_db.execute("ALTER TABLE decisions RENAME TO decisions_moved")
    try:
        r = c.get("/research/datasets/ds-pub-001")
    finally:
        pdp_db.execute("ALTER TABLE decisions_moved RENAME TO decisions")
    assert r.status == 403 and r.json()["reason_code"] == "PDP_ERROR"
    assert c.get("/research/datasets/ds-pub-001").status == 200
