"""Policy Decision Point service.

  POST /v1/decide            decision request from the PEP (service token)
  GET  /admin/policy         read active policy        (PEP assertion: pdp:policy-store/read)
  PUT  /admin/policy         install new policy        (PEP assertion: pdp:policy-store/administer)
  GET  /admin/decisions      read recent decisions     (PEP assertion: pdp:decision-log/read)

The PDP itself consults the PIP for device posture and risk events (per NIST
SP 800-207, the policy engine pulls from information points), so the PEP
cannot vouch for a device's posture.
"""
from __future__ import annotations

import hashlib
import json

from flask import Flask, g, jsonify, request
from pydantic import ValidationError

from ..common import assertion as zassert
from ..common import keys, tokens
from ..common.config import Settings
from ..common.db import Database
from ..common.seclog import SecurityLogger, iso
from ..common.transport import ServiceClient, ServiceUnavailable
from ..common.webutil import error, init_app
from . import engine
from .policy_store import PolicyIntegrityError, PolicyStore

SERVICE = "pdp"

DECISION_SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions(
  decision_id TEXT PRIMARY KEY,
  ts REAL NOT NULL,
  ts_iso TEXT NOT NULL,
  request_id TEXT,
  subject_id TEXT,
  role TEXT,
  session_ref TEXT,
  device_id TEXT,
  resource TEXT,
  action TEXT,
  network TEXT,
  source_ip_hash TEXT,
  risk_score INTEGER,
  risk_components TEXT,
  policy_version INTEGER,
  policy_sha256 TEXT,
  rule_id TEXT,
  outcome TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  inputs TEXT,
  evaluation TEXT
);
CREATE INDEX IF NOT EXISTS ix_decisions_ts ON decisions(ts);
"""


def open_db(settings: Settings) -> Database:
    return Database(settings.data_dir / "pdp.db", DECISION_SCHEMA)


def sanitized_inputs(inp: dict, now: float) -> dict:
    """What is kept in the decision log: enough to explain and replay the
    decision, nothing that works as a credential, no raw IP address."""
    s, d, c = inp.get("subject", {}), inp.get("device", {}), inp.get("context", {})

    def age(ts):
        return None if not ts else round(now - float(ts), 1)

    return {
        "subject": {
            "user_id": s.get("user_id"),
            "role": s.get("role"),
            "projects": (s.get("attributes") or {}).get("projects"),
            "status": s.get("status"),
            "mfa_age_s": age(s.get("mfa_time")),
            "session_age_s": age(s.get("session_created_at")),
            "login_network": s.get("login_network"),
            "failed_logins_15m": s.get("failed_logins_15m"),
        },
        "device": {
            "device_id": d.get("device_id"),
            "owner": d.get("owner"),
            "registered": d.get("registered"),
            "managed": d.get("managed"),
            "compliant": d.get("compliant"),
            "posture_age_s": age(d.get("last_assessed")),
        },
        "resource": inp.get("resource", {}).get("id"),
        "action": inp.get("action"),
        "context": {
            "network": c.get("network"),
            "request_rate_per_min": c.get("request_rate_per_min"),
            "source_ip_hash": c.get("source_ip_hash"),
        },
        "risk_events": [{"kind": e.get("kind"), "severity": e.get("severity")} for e in inp.get("risk_events", [])],
    }


def create_app(settings: Settings, pip_client: ServiceClient) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    clock = settings.clock
    db = open_db(settings)
    key = keys.load_private(settings.keys_dir, "pdp")
    store = PolicyStore(db, key)
    log = SecurityLogger(SERVICE, settings.logs_dir / "pdp.jsonl", clock)
    pep_pub = keys.load_public(settings.keys_dir, "pep")
    svc_auth = tokens.ServiceAuthenticator("zt-pdp", {"zt-pep": pep_pub}, clock)
    admin_verifier = zassert.AssertionVerifier("pdp-admin", pep_pub, clock)
    app.config.update(DB=db, STORE=store, LOG=log)

    def pip_get(path: str, query: dict | None = None) -> dict:
        tok = tokens.issue_service_token(key, iss="zt-pdp", aud="zt-pip", clock=clock,
                                         ttl=settings.service_token_ttl_s)
        r = pip_client.get(path, headers={tokens.SERVICE_TOKEN_HEADER: tok}, query=query)
        if r.status != 200:
            raise ServiceUnavailable(f"pip status {r.status}")
        return r.json()

    def record(decision_id: str, req: dict, inp: dict, dec: engine.Decision,
               version: int | None, sha: str | None, now: float) -> None:
        subj = inp.get("subject", {})
        sid = subj.get("session_id") or ""
        db.execute(
            "INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                decision_id, now, iso(now), req.get("request_id"), subj.get("user_id"), subj.get("role"),
                hashlib.sha256(sid.encode()).hexdigest()[:16] if sid else None,
                inp.get("device", {}).get("device_id") or req.get("device_id"),
                req.get("resource"), req.get("action"), inp.get("context", {}).get("network"),
                inp.get("context", {}).get("source_ip_hash"), dec.risk_score,
                json.dumps(dec.risk_components), version, sha, dec.rule_id, dec.outcome, dec.reason_code,
                json.dumps(sanitized_inputs(inp, now)),
                json.dumps({"evaluated": dec.evaluated, "obligations": dec.obligations,
                            "missing_inputs": dec.missing_inputs}),
            ),
        )
        log.event(
            "POLICY_DECISION", result="recorded", actor=subj.get("user_id"), resource=req.get("resource"),
            action=req.get("action"), decision=dec.outcome, reason_code=dec.reason_code,
            request_id=req.get("request_id"), decision_id=decision_id, rule_id=dec.rule_id,
            risk_score=dec.risk_score, policy_version=version,
        )

    # ------------------------------------------------------------- decisions
    @app.post("/v1/decide")
    def decide():
        try:
            svc_auth.verify(request.headers.get(tokens.SERVICE_TOKEN_HEADER), allowed=["zt-pep"])
        except tokens.TokenError as exc:
            log.event("INTERNAL_AUTH", result="failure", reason_code=exc.code, request_id=g.request_id)
            return error(401, "service_auth_failed")
        req = request.get_json(silent=True) or {}
        now = clock()
        decision_id = "d-" + tokens.new_id(12)
        subject = dict(req.get("subject") or {})
        device_id = str(req.get("device_id") or "")
        inp: dict = {
            "subject": subject,
            "device": {},
            "resource": {"id": req.get("resource")},
            "action": req.get("action"),
            "context": dict(req.get("context") or {}),
            "risk_events": [],
        }
        version = sha = None
        try:
            version, sha, policy = store.load_active()
        except PolicyIntegrityError as exc:
            dec = engine.Decision(outcome=engine.DENY, reason_code="POLICY_INTEGRITY_FAILURE", rule_id="ZT-DEFAULT")
            log.event("POLICY_INTEGRITY_FAILURE", result="failure", reason_code=str(exc), request_id=g.request_id,
                      severity="critical")
            record(decision_id, req, inp, dec, None, None, now)
            return jsonify(decision_id=decision_id, outcome=dec.outcome, reason_code=dec.reason_code,
                           rule_id=dec.rule_id, policy_version=None)
        try:
            if device_id:
                dev = pip_get(f"/internal/devices/{device_id}")
                if dev.get("found"):
                    inp["device"] = {k: dev.get(k) for k in
                                     ("device_id", "owner", "registered", "managed", "compliant", "last_assessed")}
            if subject.get("user_id"):
                ev = pip_get("/internal/risk-events", {
                    "subject": subject["user_id"], "sid": subject.get("session_id", ""),
                    "since": now - policy.risk.event_window_s,
                })
                inp["risk_events"] = ev.get("events", [])
            dec = engine.decide(inp, policy, now)
        except ServiceUnavailable:
            dec = engine.Decision(outcome=engine.DENY, reason_code="CONTEXT_SOURCE_UNAVAILABLE",
                                  rule_id="ZT-DEFAULT")
        record(decision_id, req, inp, dec, version, sha, now)
        return jsonify(
            decision_id=decision_id,
            outcome=dec.outcome,
            reason_code=dec.reason_code,
            rule_id=dec.rule_id,
            risk_score=dec.risk_score,
            obligations=dec.obligations,
            policy_version=version,
        )

    # ------------------------------------------------------------ administration
    def admin_claims(action: str, resource: str):
        try:
            return admin_verifier.verify(
                request.headers.get(zassert.ASSERTION_HEADER), method=request.method, path=request.path,
                action=action, resource=resource,
            )
        except tokens.TokenError as exc:
            return exc

    @app.get("/admin/policy")
    def get_policy():
        claims = admin_claims("read", "pdp:policy-store")
        if isinstance(claims, tokens.TokenError):
            log.event("POLICY_READ", result="failure", reason_code=claims.code, request_id=g.request_id,
                      resource="pdp:policy-store", action="read")
            return error(401, "enforcement_assertion_required")
        try:
            version, sha, bundle = store.load_active()
        except PolicyIntegrityError as exc:
            return error(503, "policy_integrity_failure", detail=str(exc))
        log.event("POLICY_READ", result="success", actor=claims["sub"], resource="pdp:policy-store",
                  action="read", request_id=g.request_id)
        return jsonify(version=version, sha256=sha, policy=bundle.model_dump(mode="json", exclude_none=True))

    @app.put("/admin/policy")
    def put_policy():
        claims = admin_claims("administer", "pdp:policy-store")
        now = clock()
        old = store.active_meta() or {}
        if isinstance(claims, tokens.TokenError):
            store.audit(ts=now, actor=None, operation="install", result="rejected", reason=claims.code,
                        old_version=old.get("version"), old_sha256=old.get("sha256"), request_id=g.request_id)
            log.event("POLICY_CHANGE", result="rejected", reason_code=claims.code, request_id=g.request_id,
                      resource="pdp:policy-store", action="administer")
            return error(401, "enforcement_assertion_required")
        body = request.get_json(silent=True) or {}
        content, comment = body.get("policy"), str(body.get("comment", ""))[:500]
        if not isinstance(content, dict) or not comment:
            return error(400, "policy_and_comment_required")
        try:
            meta = store.install(content, actor=claims["sub"], comment=comment, now=now)
        except ValidationError as exc:
            store.audit(ts=now, actor=claims["sub"], operation="install", result="rejected",
                        reason="SCHEMA_INVALID", old_version=old.get("version"), old_sha256=old.get("sha256"),
                        request_id=g.request_id, decision_id=claims["decision_id"])
            log.event("POLICY_CHANGE", result="rejected", actor=claims["sub"], reason_code="SCHEMA_INVALID",
                      request_id=g.request_id, resource="pdp:policy-store", action="administer",
                      errors=exc.error_count())
            return error(422, "policy_invalid", errors=[e["msg"] for e in exc.errors()][:10])
        store.audit(ts=now, actor=claims["sub"], operation="install", result="applied", reason=comment,
                    old_version=old.get("version"), new_version=meta["version"], old_sha256=old.get("sha256"),
                    new_sha256=meta["sha256"], request_id=g.request_id, decision_id=claims["decision_id"])
        log.event("POLICY_CHANGE", result="applied", actor=claims["sub"], resource="pdp:policy-store",
                  action="administer", request_id=g.request_id, decision_id=claims["decision_id"],
                  old_version=old.get("version"), new_version=meta["version"], new_sha256=meta["sha256"])
        return jsonify(status="applied", **meta)

    @app.get("/admin/decisions")
    def list_decisions():
        claims = admin_claims("read", "pdp:decision-log")
        if isinstance(claims, tokens.TokenError):
            log.event("DECISION_LOG_READ", result="failure", reason_code=claims.code, request_id=g.request_id)
            return error(401, "enforcement_assertion_required")
        try:
            limit = max(1, min(200, int(request.args.get("limit", 50))))
        except ValueError:
            limit = 50
        rows = db.query(
            "SELECT decision_id, ts_iso, request_id, subject_id, role, device_id, resource, action, network, "
            "risk_score, policy_version, rule_id, outcome, reason_code FROM decisions ORDER BY ts DESC LIMIT ?",
            (limit,),
        )
        log.event("DECISION_LOG_READ", result="success", actor=claims["sub"], resource="pdp:decision-log",
                  action="read", request_id=g.request_id, rows=len(rows))
        return jsonify(decisions=rows)

    return app
