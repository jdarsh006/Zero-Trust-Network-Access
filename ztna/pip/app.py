"""Policy Information Point: device registry, device posture and risk signals.

  POST /posture/report             signed posture report from a device agent
  GET  /internal/devices/<id>      device record + computed compliance (PEP, PDP)
  GET  /internal/risk-events       recent risk events for a subject/session (PDP)
  POST /lab/risk-events            inject a simulated risk event (lab only)

Posture reports are JWTs signed with the device's own Ed25519 key, so a
report cannot be forged for a device without its key. "registered" and
"managed" are set by the registry (administrator), never self-reported.
Limitation: without hardware attestation, a fully compromised device could
sign a false report; this is documented as a residual risk.
"""
from __future__ import annotations

import json

from flask import Flask, g, jsonify, request

from ..common import keys, tokens
from ..common.config import Settings
from ..common.db import Database
from ..common.seclog import SecurityLogger
from ..common.webutil import error, init_app

SERVICE = "pip"
REPORT_TYP = "zt-posture+jwt"
POSTURE_FIELDS = ("os_patched", "disk_encrypted", "firewall_on", "edr_running")
RISK_EVENT_KINDS = {"impossible_travel", "threat_intel_ip", "anomalous_download", "credential_leak", "custom"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  device_id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  public_key TEXT NOT NULL,
  registered INTEGER NOT NULL DEFAULT 1,
  managed INTEGER NOT NULL DEFAULT 0,
  os TEXT,
  os_patched INTEGER,
  disk_encrypted INTEGER,
  firewall_on INTEGER,
  edr_running INTEGER,
  last_assessed REAL
);
CREATE TABLE IF NOT EXISTS posture_reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  ts REAL NOT NULL,
  report TEXT NOT NULL,
  jti TEXT UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject TEXT NOT NULL,
  sid TEXT,
  kind TEXT NOT NULL,
  severity INTEGER NOT NULL,
  ts REAL NOT NULL,
  source TEXT NOT NULL
);
"""


def open_db(settings: Settings) -> Database:
    return Database(settings.data_dir / "pip.db", SCHEMA)


def compliance(row: dict) -> bool | None:
    """None = never assessed (unknown), which the PDP treats as missing input."""
    if row.get("last_assessed") is None:
        return None
    return all(bool(row.get(f)) for f in POSTURE_FIELDS)


def device_view(row: dict) -> dict:
    return {
        "device_id": row["device_id"],
        "owner": row["owner"],
        "registered": bool(row["registered"]),
        "managed": bool(row["managed"]),
        "os": row["os"],
        "posture": {f: (None if row[f] is None else bool(row[f])) for f in POSTURE_FIELDS},
        "compliant": compliance(row),
        "last_assessed": row["last_assessed"],
        "public_key": row["public_key"],
    }


def create_app(settings: Settings) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    clock = settings.clock
    db = open_db(settings)
    log = SecurityLogger(SERVICE, settings.logs_dir / "pip.jsonl", clock)
    trusted = {
        "zt-pep": keys.load_public(settings.keys_dir, "pep"),
        "zt-pdp": keys.load_public(settings.keys_dir, "pdp"),
        "zt-simulator": keys.load_public(settings.keys_dir, "simulator"),
    }
    svc_auth = tokens.ServiceAuthenticator("zt-pip", trusted, clock)
    app.config["DB"] = db

    def require_service(allowed: list[str]):
        try:
            return svc_auth.verify(request.headers.get(tokens.SERVICE_TOKEN_HEADER), allowed=allowed)
        except tokens.TokenError as exc:
            log.event("INTERNAL_AUTH", result="failure", reason_code=exc.code, request_id=g.request_id,
                      resource=request.path)
            return None

    @app.post("/posture/report")
    def posture_report():
        body = request.get_json(silent=True) or {}
        report = body.get("report")
        if not isinstance(report, str):
            return error(400, "report_required")
        try:
            device_id = tokens.unverified_claims(report).get("iss")
        except tokens.TokenError:
            return error(400, "report_malformed")
        row = db.query_one("SELECT * FROM devices WHERE device_id=?", (device_id,))
        if not row or not row["registered"]:
            log.event("POSTURE_REPORT", result="failure", resource=str(device_id)[:64],
                      reason_code="DEVICE_UNREGISTERED", request_id=g.request_id)
            return error(403, "device_not_registered")
        try:
            claims = tokens.verify(
                report, keys.public_from_pem_text(row["public_key"]), clock=clock, audience="zt-pip",
                issuer=device_id, typ=REPORT_TYP, required=("exp", "iat", "jti", "posture"),
            )
        except tokens.TokenError as exc:
            log.event("POSTURE_REPORT", result="failure", resource=device_id, reason_code=exc.code,
                      request_id=g.request_id)
            return error(401, "report_rejected")
        posture = claims["posture"] if isinstance(claims["posture"], dict) else {}
        if not all(isinstance(posture.get(f), bool) for f in POSTURE_FIELDS):
            return error(400, "posture_fields_required", required=list(POSTURE_FIELDS))
        if db.query_one("SELECT 1 FROM posture_reports WHERE jti=?", (claims["jti"],)):
            log.event("POSTURE_REPORT", result="failure", resource=device_id, reason_code="REPORT_REPLAYED",
                      request_id=g.request_id)
            return error(401, "report_rejected")
        now = clock()
        db.execute(
            "UPDATE devices SET os=?, os_patched=?, disk_encrypted=?, firewall_on=?, edr_running=?, "
            "last_assessed=? WHERE device_id=?",
            (str(posture.get("os", row["os"]))[:64], *(int(posture[f]) for f in POSTURE_FIELDS), now, device_id),
        )
        db.execute("INSERT INTO posture_reports(device_id, ts, report, jti) VALUES(?,?,?,?)",
                   (device_id, now, json.dumps(posture), claims["jti"]))
        updated = db.query_one("SELECT * FROM devices WHERE device_id=?", (device_id,))
        log.event("POSTURE_REPORT", result="success", resource=device_id, request_id=g.request_id,
                  compliant=compliance(updated), posture=posture)
        return jsonify(status="accepted", compliant=compliance(updated))

    @app.get("/internal/devices/<device_id>")
    def get_device(device_id: str):
        if require_service(["zt-pep", "zt-pdp"]) is None:
            return error(401, "service_auth_failed")
        row = db.query_one("SELECT * FROM devices WHERE device_id=?", (device_id,))
        if not row:
            return jsonify(found=False, device_id=device_id)
        return jsonify(found=True, **device_view(row))

    @app.get("/internal/risk-events")
    def risk_events():
        if require_service(["zt-pdp"]) is None:
            return error(401, "service_auth_failed")
        subject = request.args.get("subject", "")
        sid = request.args.get("sid", "")
        since = float(request.args.get("since", clock() - 3600))
        rows = db.query(
            "SELECT kind, severity, ts, sid FROM risk_events WHERE subject=? AND ts>=? "
            "AND (sid IS NULL OR sid=?) ORDER BY ts",
            (subject, since, sid),
        )
        return jsonify(events=rows)

    @app.post("/lab/risk-events")
    def lab_risk_event():
        if not settings.lab_simulation:
            return error(404, "not_found")
        caller = require_service(["zt-simulator"])
        if caller is None:
            return error(401, "service_auth_failed")
        body = request.get_json(silent=True) or {}
        kind = body.get("kind")
        try:
            severity = int(body.get("severity", 0))
        except (TypeError, ValueError):
            severity = -1
        if kind not in RISK_EVENT_KINDS or not 0 <= severity <= 100 or not body.get("subject"):
            return error(400, "invalid_event")
        db.execute(
            "INSERT INTO risk_events(subject, sid, kind, severity, ts, source) VALUES(?,?,?,?,?,?)",
            (str(body["subject"]), body.get("sid"), kind, severity, clock(), caller),
        )
        log.event("RISK_EVENT_RECORDED", result="success", actor=caller, resource=str(body["subject"]),
                  request_id=g.request_id, kind=kind, severity=severity)
        return jsonify(status="recorded"), 201

    return app
