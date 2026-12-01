"""Identity Provider (IdP).

Public endpoints (called by clients):
  POST /auth/login     username + password + device_id -> access & refresh token
  POST /auth/step-up   TOTP code -> new access token carrying amr=["pwd","otp"]
  POST /auth/refresh   rotate refresh token -> new access token
  POST /auth/logout    revoke the session server-side

Internal endpoint (service token from the PEP only):
  GET  /internal/sessions/<sid>   session state + subject attributes (PIP role)

Administrative endpoint (reachable only through the PEP, with an assertion):
  POST /admin/sessions/<sid>/revoke
"""
from __future__ import annotations

import json
import re

from flask import Flask, g, jsonify, request

from ..common import assertion as zassert
from ..common import keys, otp, passwords, tokens
from ..common.config import Settings
from ..common.db import Database
from ..common.netctx import categorize, source_ip
from ..common.seclog import SecurityLogger
from ..common.webutil import bearer_token, error, init_app

SERVICE = "idp"
ISSUER = "zt-idp"
AUDIENCE = "zt-pep"
ACCESS_TYP = "zt-at+jwt"
FAILED_LOGIN_WINDOW_S = 900

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  user_id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  attributes TEXT NOT NULL DEFAULT '{}',
  totp_seed_enc TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  failed_count INTEGER NOT NULL DEFAULT 0,
  lockout_until REAL NOT NULL DEFAULT 0,
  last_otp_step INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE IF NOT EXISTS login_failures(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  sid TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(user_id),
  device_id TEXT NOT NULL,
  created_at REAL NOT NULL,
  login_network TEXT NOT NULL,
  mfa_at REAL,
  otp_failures INTEGER NOT NULL DEFAULT 0,
  refresh_hash TEXT,
  refresh_expires REAL,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_reason TEXT,
  revoked_at REAL
);
"""

_USERNAME = re.compile(r"^[a-z0-9._-]{3,64}$")
_DEVICE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")


def open_db(settings: Settings) -> Database:
    return Database(settings.data_dir / "idp.db", SCHEMA)


def seed_cipher(settings: Settings) -> otp.SeedCipher:
    path = settings.keys_dir / "idp_seed.key"
    return otp.SeedCipher(path.read_bytes())


def create_app(settings: Settings) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    clock = settings.clock
    db = open_db(settings)
    cipher = seed_cipher(settings)
    signing_key = keys.load_private(settings.keys_dir, "idp")
    log = SecurityLogger(SERVICE, settings.logs_dir / "idp.jsonl", clock)
    svc_auth = tokens.ServiceAuthenticator(
        "zt-idp-internal", {"zt-pep": keys.load_public(settings.keys_dir, "pep")}, clock
    )
    admin_verifier = zassert.AssertionVerifier("idp-admin", keys.load_public(settings.keys_dir, "pep"), clock)
    dummy = passwords.dummy_hash(settings.scrypt_n)
    app.config["DB"] = db
    app.config["LOG"] = log

    # ---------------------------------------------------------------- helpers
    def issue_access(user: dict, sess: dict, amr: list[str]) -> str:
        now = int(clock())
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": user["user_id"],
            "sid": sess["sid"],
            "did": sess["device_id"],
            "amr": amr,
            "auth_time": int(sess["created_at"]),
            "iat": now,
            "exp": now + settings.access_token_ttl_s,
            "jti": tokens.new_id(),
        }
        if sess.get("mfa_at"):
            claims["mfa_time"] = int(sess["mfa_at"])
        return tokens.sign(signing_key, claims, typ=ACCESS_TYP)

    def new_refresh(sid: str) -> str:
        rt = tokens.new_id(32)
        db.execute(
            "UPDATE sessions SET refresh_hash=?, refresh_expires=? WHERE sid=?",
            (tokens.b64url_sha256(rt), clock() + settings.refresh_token_ttl_s, sid),
        )
        return rt

    def token_response(user: dict, sess: dict, amr: list[str], refresh: str | None = None):
        body = {
            "token_type": "Bearer",
            "access_token": issue_access(user, sess, amr),
            "expires_in": settings.access_token_ttl_s,
            "session_id": sess["sid"],
            "amr": amr,
        }
        if refresh:
            body["refresh_token"] = refresh
        return jsonify(body)

    def session_from_bearer(allow_expired: bool = False) -> tuple[dict, dict, dict] | None:
        tok = bearer_token()
        try:
            claims = tokens.verify(
                tok or "",
                signing_key.public_key(),
                clock=clock,
                check_exp=not allow_expired,
                audience=AUDIENCE,
                issuer=ISSUER,
                typ=ACCESS_TYP,
                required=("exp", "iat", "jti", "sub", "sid", "did"),
            )
        except tokens.TokenError as exc:
            log.event("AUTHN_TOKEN_REJECTED", result="failure", reason_code=exc.code, request_id=g.request_id)
            return None
        sess = db.query_one("SELECT * FROM sessions WHERE sid=?", (claims["sid"],))
        user = db.query_one("SELECT * FROM users WHERE user_id=?", (claims["sub"],))
        if not sess or not user or sess["revoked"] or user["status"] != "active":
            log.event("AUTHN_SESSION_INACTIVE", result="failure", actor=claims["sub"],
                      reason_code="SESSION_REVOKED", request_id=g.request_id)
            return None
        return claims, sess, user

    def amr_for(sess: dict) -> list[str]:
        return ["pwd", "otp"] if sess.get("mfa_at") else ["pwd"]

    def revoke(sid: str, reason: str) -> None:
        db.execute(
            "UPDATE sessions SET revoked=1, revoked_reason=?, revoked_at=?, refresh_hash=NULL WHERE sid=?",
            (reason, clock(), sid),
        )

    # ------------------------------------------------------------- endpoints
    @app.post("/auth/login")
    def login():
        body = request.get_json(silent=True) or {}
        username = str(body.get("username", "")).strip().lower()
        password = str(body.get("password", ""))
        device_id = str(body.get("device_id", ""))
        net = categorize(source_ip(request, settings.lab_simulation), settings.network_map)
        generic = lambda: error(401, "invalid_credentials")  # noqa: E731 - same answer for every failure

        if not _USERNAME.match(username) or not _DEVICE.match(device_id) or not password:
            log.event("AUTHN_LOGIN", result="failure", reason_code="MALFORMED_REQUEST", request_id=g.request_id)
            return generic()

        user = db.query_one("SELECT * FROM users WHERE username=?", (username,))
        now = clock()
        if user is None:
            passwords.verify_password(password, dummy)  # equalise timing
            log.event("AUTHN_LOGIN", result="failure", reason_code="UNKNOWN_USER", request_id=g.request_id,
                      network=net)
            return generic()
        if user["lockout_until"] > now:
            log.event("AUTHN_LOGIN", result="failure", actor=user["user_id"], reason_code="ACCOUNT_LOCKED",
                      request_id=g.request_id, network=net)
            return generic()
        if not passwords.verify_password(password, user["pw_hash"]):
            failed = user["failed_count"] + 1
            lock = now + settings.lockout_duration_s if failed >= settings.lockout_threshold else 0
            db.execute("UPDATE users SET failed_count=?, lockout_until=? WHERE user_id=?",
                       (0 if lock else failed, lock, user["user_id"]))
            db.execute("INSERT INTO login_failures(user_id, ts) VALUES(?,?)", (user["user_id"], now))
            log.event("AUTHN_LOGIN", result="failure", actor=user["user_id"],
                      reason_code="LOCKOUT_TRIGGERED" if lock else "BAD_PASSWORD",
                      request_id=g.request_id, network=net, consecutive_failures=failed)
            return generic()
        if user["status"] != "active":
            log.event("AUTHN_LOGIN", result="failure", actor=user["user_id"], reason_code="ACCOUNT_DISABLED",
                      request_id=g.request_id)
            return generic()

        db.execute("UPDATE users SET failed_count=0 WHERE user_id=?", (user["user_id"],))
        sid = "s-" + tokens.new_id(18)
        db.execute(
            "INSERT INTO sessions(sid, user_id, device_id, created_at, login_network) VALUES(?,?,?,?,?)",
            (sid, user["user_id"], device_id, now, net),
        )
        sess = db.query_one("SELECT * FROM sessions WHERE sid=?", (sid,))
        refresh = new_refresh(sid)
        log.event("AUTHN_LOGIN", result="success", actor=user["user_id"], request_id=g.request_id,
                  device_id=device_id, network=net)
        return token_response(user, sess, ["pwd"], refresh)

    @app.post("/auth/step-up")
    def step_up():
        found = session_from_bearer()
        if not found:
            return error(401, "invalid_token")
        claims, sess, user = found
        code = str((request.get_json(silent=True) or {}).get("otp", ""))
        seed = cipher.decrypt(user["totp_seed_enc"], aad=user["user_id"])
        step = otp.verify(seed, code, clock())
        if step is None or step <= user["last_otp_step"]:
            failures = sess["otp_failures"] + 1
            db.execute("UPDATE sessions SET otp_failures=? WHERE sid=?", (failures, sess["sid"]))
            reason = "OTP_REUSED" if step is not None else "OTP_INVALID"
            if failures >= settings.otp_max_failures:
                revoke(sess["sid"], "OTP_FAILURE_LIMIT")
                reason = "OTP_FAILURE_LIMIT_SESSION_REVOKED"
            log.event("AUTHN_STEP_UP", result="failure", actor=user["user_id"], reason_code=reason,
                      request_id=g.request_id)
            return error(401, "step_up_failed")
        now = clock()
        db.execute("UPDATE users SET last_otp_step=? WHERE user_id=?", (step, user["user_id"]))
        db.execute("UPDATE sessions SET mfa_at=?, otp_failures=0 WHERE sid=?", (now, sess["sid"]))
        sess = db.query_one("SELECT * FROM sessions WHERE sid=?", (sess["sid"],))
        log.event("AUTHN_STEP_UP", result="success", actor=user["user_id"], request_id=g.request_id)
        return token_response(user, sess, ["pwd", "otp"])

    @app.post("/auth/refresh")
    def refresh():
        rt = str((request.get_json(silent=True) or {}).get("refresh_token", ""))
        if not rt:
            return error(401, "invalid_grant")
        h = tokens.b64url_sha256(rt)
        sess = db.query_one("SELECT * FROM sessions WHERE refresh_hash=?", (h,))
        now = clock()
        if not sess:
            # Could be a replay of an already-rotated token. We cannot map it to
            # a session without storing old hashes, so it is simply rejected.
            log.event("AUTHN_REFRESH", result="failure", reason_code="REFRESH_UNKNOWN", request_id=g.request_id)
            return error(401, "invalid_grant")
        user = db.query_one("SELECT * FROM users WHERE user_id=?", (sess["user_id"],))
        if (sess["revoked"] or (sess["refresh_expires"] or 0) < now
                or now - sess["created_at"] > settings.session_max_age_s or user["status"] != "active"):
            log.event("AUTHN_REFRESH", result="failure", actor=sess["user_id"], reason_code="SESSION_INACTIVE",
                      request_id=g.request_id)
            return error(401, "invalid_grant")
        new_rt = new_refresh(sess["sid"])
        log.event("AUTHN_REFRESH", result="success", actor=sess["user_id"], request_id=g.request_id)
        return token_response(user, sess, amr_for(sess), new_rt)

    @app.post("/auth/logout")
    def logout():
        found = session_from_bearer(allow_expired=True)
        if not found:
            return error(401, "invalid_token")
        _claims, sess, user = found
        revoke(sess["sid"], "LOGOUT")
        log.event("AUTHN_LOGOUT", result="success", actor=user["user_id"], request_id=g.request_id)
        return jsonify(status="logged_out")

    @app.get("/internal/sessions/<sid>")
    def introspect(sid: str):
        try:
            svc_auth.verify(request.headers.get(tokens.SERVICE_TOKEN_HEADER), allowed=["zt-pep"])
        except tokens.TokenError as exc:
            log.event("INTERNAL_AUTH", result="failure", reason_code=exc.code, request_id=g.request_id)
            return error(401, "service_auth_failed")
        sess = db.query_one("SELECT * FROM sessions WHERE sid=?", (sid,))
        if not sess:
            return jsonify(active=False, reason="SESSION_UNKNOWN")
        user = db.query_one("SELECT * FROM users WHERE user_id=?", (sess["user_id"],))
        now = clock()
        reason = None
        if sess["revoked"]:
            reason = "SESSION_REVOKED"
        elif user["status"] != "active":
            reason = "ACCOUNT_DISABLED"
        elif now - sess["created_at"] > settings.session_max_age_s:
            reason = "SESSION_EXPIRED"
        failures = db.query_one(
            "SELECT COUNT(*) AS n FROM login_failures WHERE user_id=? AND ts>?",
            (user["user_id"], now - FAILED_LOGIN_WINDOW_S),
        )["n"]
        return jsonify(
            active=reason is None,
            reason=reason,
            subject={
                "user_id": user["user_id"],
                "role": user["role"],
                "attributes": json.loads(user["attributes"]),
                "status": user["status"],
            },
            session={
                "sid": sess["sid"],
                "device_id": sess["device_id"],
                "created_at": sess["created_at"],
                "login_network": sess["login_network"],
                "mfa_at": sess["mfa_at"],
            },
            signals={"failed_logins_15m": failures},
        )

    @app.post("/admin/sessions/<sid>/revoke")
    def admin_revoke(sid: str):
        try:
            claims = admin_verifier.verify(
                request.headers.get(zassert.ASSERTION_HEADER), method=request.method, path=request.path,
                action="administer", resource="idp:sessions",
            )
        except tokens.TokenError as exc:
            log.event("ADMIN_SESSION_REVOKE", result="failure", reason_code=exc.code, request_id=g.request_id,
                      resource="idp:sessions", action="administer")
            return error(401, "enforcement_assertion_required")
        sess = db.query_one("SELECT sid, user_id FROM sessions WHERE sid=?", (sid,))
        if not sess:
            return error(404, "not_found")
        revoke(sid, "ADMIN_REVOKED")
        log.event("ADMIN_SESSION_REVOKE", result="success", actor=claims["sub"], resource="idp:sessions",
                  action="administer", request_id=g.request_id, target_user=sess["user_id"],
                  decision_id=claims["decision_id"])
        return jsonify(status="revoked", sid=sid)

    return app
