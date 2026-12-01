"""Policy Enforcement Point (gateway). Every protected request goes through
this sequence; any failure stops the request (fail-closed):

  1. Map method+path to (service, resource id, action)
  2. Validate the access token (signature, issuer, audience, type, expiry)
  3. Verify the device proof-of-possession (signed by the device key the
     token is bound to; method/path/token-hash bound; single use)
  4. Introspect the session at the IdP (revocation, disablement, age)
  5. Ask the PDP for a decision with identity + request context
  6. permit  -> forward upstream with a single-use signed assertion
     step_up -> 401 step_up_required
     deny    -> 403 access_denied (reason code + decision id)
"""
from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass

from flask import Flask, Response as FlaskResponse, g, jsonify, request

from ..common import assertion as zassert
from ..common import keys, tokens
from ..common.config import Settings
from ..common.netctx import categorize, pseudonymise_ip, source_ip
from ..common.seclog import SecurityLogger
from ..common.transport import ServiceClient, ServiceUnavailable
from ..common.webutil import bearer_token, error, init_app

SERVICE = "pep"
PROOF_HEADER = "X-Device-Proof"
PROOF_TYP = "zt-dpop+jwt"
IDP_ISSUER, ACCESS_AUD, ACCESS_TYP = "zt-idp", "zt-pep", "zt-at+jwt"
PASS_THROUGH_HEADERS = ("X-Content-SHA256",)

_ID = r"[A-Za-z0-9-]{1,64}"
_FOLDER = r"[a-z0-9-]{1,32}"
_FNAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"

# (method, path regex, upstream service, upstream path, resource id, action)
ROUTES: list[tuple[str, str, str, str, str, str]] = [
    ("GET", r"^/research/datasets$", "research-api", "/datasets", "research:catalog", "list"),
    ("GET", rf"^/research/datasets/(?P<id>{_ID})$", "research-api", "/datasets/{id}", "research:dataset:{id}", "read"),
    ("PUT", rf"^/research/datasets/(?P<id>{_ID})$", "research-api", "/datasets/{id}", "research:dataset:{id}", "write"),
    ("DELETE", rf"^/research/datasets/(?P<id>{_ID})$", "research-api", "/datasets/{id}", "research:dataset:{id}",
     "delete"),
    ("GET", rf"^/files/(?P<folder>{_FOLDER})$", "file-service", "/files/{folder}", "files:folder:{folder}", "list"),
    ("GET", rf"^/files/(?P<folder>{_FOLDER})/(?P<name>{_FNAME})$", "file-service", "/files/{folder}/{name}",
     "files:folder:{folder}", "download"),
    ("PUT", rf"^/files/(?P<folder>{_FOLDER})/(?P<name>{_FNAME})$", "file-service", "/files/{folder}/{name}",
     "files:folder:{folder}", "upload"),
    ("DELETE", rf"^/files/(?P<folder>{_FOLDER})/(?P<name>{_FNAME})$", "file-service", "/files/{folder}/{name}",
     "files:folder:{folder}", "delete"),
    ("GET", r"^/admin/policy$", "pdp-admin", "/admin/policy", "pdp:policy-store", "read"),
    ("PUT", r"^/admin/policy$", "pdp-admin", "/admin/policy", "pdp:policy-store", "administer"),
    ("GET", r"^/admin/decisions$", "pdp-admin", "/admin/decisions", "pdp:decision-log", "read"),
    ("POST", r"^/admin/sessions/(?P<sid>[A-Za-z0-9_-]{4,64})/revoke$", "idp-admin",
     "/admin/sessions/{sid}/revoke", "idp:sessions", "administer"),
]
_COMPILED = [(m, re.compile(p), svc, up, res, act) for m, p, svc, up, res, act in ROUTES]
_METHOD_ACTION = {"GET": "read", "PUT": "write", "POST": "write", "PATCH": "write", "DELETE": "delete"}


@dataclass
class Route:
    service: str | None
    upstream_path: str | None
    resource: str
    action: str


def resolve(method: str, path: str) -> Route:
    for m, rx, svc, up, res, act in _COMPILED:
        if m != method:
            continue
        mt = rx.match(path)
        if mt:
            params = mt.groupdict()
            return Route(svc, up.format(**params), res.format(**params), act)
    # Unknown routes still go to the PDP so the default-deny is decided and logged centrally.
    return Route(None, None, "unmapped:" + path[:96], _METHOD_ACTION.get(method, "unknown"))


class RateTracker:
    def __init__(self, clock):
        self.clock = clock
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> int:
        now = self.clock()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            q.append(now)
            while q and q[0] < now - 60:
                q.popleft()
            return len(q)


def create_app(settings: Settings, *, idp: ServiceClient, pip: ServiceClient, pdp: ServiceClient,
               upstreams: dict[str, ServiceClient]) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    app.config["MAX_CONTENT_LENGTH"] = settings.max_upload_bytes
    clock = settings.clock
    key = keys.load_private(settings.keys_dir, "pep")
    idp_pub = keys.load_public(settings.keys_dir, "idp")
    ip_hash_key = (settings.keys_dir / "pep_ip_hash.key").read_bytes()
    log = SecurityLogger(SERVICE, settings.logs_dir / "pep.jsonl", clock)
    proof_replay = zassert.ReplayCache(clock)
    rates = RateTracker(clock)
    app.config["LOG"] = log
    timings: dict[str, float] = {}
    app.config["TIMINGS"] = timings

    def svc_token(aud: str) -> dict:
        return {tokens.SERVICE_TOKEN_HEADER: tokens.issue_service_token(
            key, iss="zt-pep", aud=aud, clock=clock, ttl=settings.service_token_ttl_s)}

    def deny(status: int, code: str, *, reason: str, route: Route | None = None, actor=None, **extra):
        log.event("ACCESS_REJECTED", result="failure", actor=actor, resource=route.resource if route else None,
                  action=route.action if route else None, decision="deny", reason_code=reason,
                  request_id=g.request_id, http_status=status, **extra)
        return error(status, code, reason_code=reason, **{k: v for k, v in extra.items() if k == "decision_id"})

    @app.route("/<path:_p>", methods=["GET", "PUT", "POST", "DELETE", "PATCH"])
    def gateway(_p: str):
        t0 = time.perf_counter()
        path, method = request.path, request.method
        route = resolve(method, path)

        # 2. access token
        raw = bearer_token()
        try:
            at = tokens.verify(raw or "", idp_pub, clock=clock, audience=ACCESS_AUD, issuer=IDP_ISSUER,
                               typ=ACCESS_TYP, required=("exp", "iat", "jti", "sub", "sid", "did"))
        except tokens.TokenError as exc:
            return deny(401, "invalid_token", reason=exc.code, route=route)
        user_id, sid, did = at["sub"], at["sid"], at["did"]

        # 3. device proof of possession
        try:
            dev = pip.get(f"/internal/devices/{did}", headers=svc_token("zt-pip"))
        except ServiceUnavailable:
            return deny(503, "context_unavailable", reason="PIP_UNAVAILABLE", route=route, actor=user_id)
        devj = dev.json() or {}
        if dev.status != 200 or not devj.get("found") or not devj.get("registered"):
            return deny(401, "device_not_trusted", reason="DEVICE_UNREGISTERED", route=route, actor=user_id)
        try:
            proof = tokens.verify(
                request.headers.get(PROOF_HEADER, ""), keys.public_from_pem_text(devj["public_key"]),
                clock=clock, typ=PROOF_TYP, required=("iat", "jti", "htm", "htu", "ath"),
            )
            if abs(clock() - float(proof["iat"])) > settings.proof_max_skew_s:
                raise tokens.TokenError("PROOF_STALE")
            if proof["htm"] != method or proof["htu"] != path:
                raise tokens.TokenError("PROOF_REQUEST_MISMATCH")
            if proof["ath"] != tokens.b64url_sha256(raw or ""):
                raise tokens.TokenError("PROOF_TOKEN_MISMATCH")
            if not proof_replay.check_and_add("proof:" + str(proof["jti"]),
                                              float(proof["iat"]) + settings.proof_max_skew_s):
                raise tokens.TokenError("PROOF_REPLAYED")
        except tokens.TokenError as exc:
            code = "PROOF_" + exc.code[len("TOKEN_"):] if exc.code.startswith("TOKEN_") else exc.code
            return deny(401, "invalid_device_proof", reason=code, route=route, actor=user_id)

        # 4. session introspection (continuous: every request)
        try:
            intro = idp.get(f"/internal/sessions/{sid}", headers=svc_token("zt-idp-internal"))
        except ServiceUnavailable:
            return deny(503, "identity_unavailable", reason="IDP_UNAVAILABLE", route=route, actor=user_id)
        ij = intro.json() or {}
        if intro.status != 200 or not ij.get("active"):
            return deny(401, "session_inactive", reason=ij.get("reason") or "SESSION_UNKNOWN", route=route,
                        actor=user_id)
        if ij["session"]["device_id"] != did:
            return deny(401, "session_inactive", reason="DEVICE_BINDING_MISMATCH", route=route, actor=user_id)

        # 5. decision
        src = source_ip(request, settings.lab_simulation)
        subj = ij["subject"]
        decision_req = {
            "request_id": g.request_id,
            "subject": {
                "user_id": subj["user_id"],
                "role": subj["role"],
                "attributes": subj["attributes"],
                "status": subj["status"],
                "session_id": sid,
                "session_created_at": ij["session"]["created_at"],
                "login_network": ij["session"]["login_network"],
                "mfa_time": at.get("mfa_time") if "otp" in (at.get("amr") or []) else None,
                "failed_logins_15m": ij["signals"]["failed_logins_15m"],
            },
            "device_id": did,
            "resource": route.resource,
            "action": route.action,
            "context": {
                "timestamp": clock(),
                "network": categorize(src, settings.network_map),
                "request_rate_per_min": rates.hit(sid),
                "source_ip_hash": pseudonymise_ip(src, ip_hash_key),
            },
        }
        t_pdp = time.perf_counter()
        try:
            dr = pdp.post("/v1/decide", json=decision_req, headers=svc_token("zt-pdp"))
        except ServiceUnavailable:
            return deny(503, "decision_unavailable", reason="PDP_UNAVAILABLE", route=route, actor=user_id)
        timings["pdp_ms"] = (time.perf_counter() - t_pdp) * 1000
        d = dr.json() or {}
        outcome = d.get("outcome") if dr.status == 200 else None
        did_ = d.get("decision_id")
        if outcome == "step_up":
            log.event("ACCESS_STEP_UP", result="challenge", actor=user_id, resource=route.resource,
                      action=route.action, decision="step_up", reason_code=d.get("reason_code"),
                      request_id=g.request_id, decision_id=did_, risk_score=d.get("risk_score"))
            resp = jsonify(error="step_up_required", reason_code=d.get("reason_code"), decision_id=did_,
                           required=d.get("obligations", {}).get("step_up", "otp"), request_id=g.request_id)
            resp.status_code = 401
            resp.headers["WWW-Authenticate"] = 'Bearer error="insufficient_user_authentication", acr="otp"'
            return resp
        if outcome != "permit":
            return deny(403, "access_denied", reason=d.get("reason_code") or "PDP_ERROR", route=route,
                        actor=user_id, decision_id=did_)
        if route.service is None or route.service not in upstreams:  # defensive: permit for unmapped route
            return deny(403, "access_denied", reason="NO_UPSTREAM", route=route, actor=user_id, decision_id=did_)

        # 6. forward with single-use assertion
        token = zassert.issue(
            key, audience=route.service, subject=user_id, role=subj["role"], resource=route.resource,
            action=route.action, method=method, path=route.upstream_path, decision_id=did_, clock=clock,
            ttl=settings.assertion_ttl_s,
        )
        headers = {zassert.ASSERTION_HEADER: token, "X-Request-ID": g.request_id}
        if request.content_type:
            headers["Content-Type"] = request.content_type
        try:
            up = upstreams[route.service].request(
                method, route.upstream_path, data=request.get_data() or None, headers=headers,
                query=request.args.to_dict() or None,
            )
        except ServiceUnavailable:
            return deny(502, "upstream_unavailable", reason="UPSTREAM_UNAVAILABLE", route=route, actor=user_id,
                        decision_id=did_)
        log.event("ACCESS_PERMITTED", result="success" if up.status < 400 else "upstream_error", actor=user_id,
                  resource=route.resource, action=route.action, decision="permit", reason_code=d.get("reason_code"),
                  request_id=g.request_id, decision_id=did_, rule_id=d.get("rule_id"),
                  risk_score=d.get("risk_score"), upstream_status=up.status)
        timings["total_ms"] = (time.perf_counter() - t0) * 1000
        out = FlaskResponse(up.body, status=up.status, content_type=up.content_type)
        out.headers["X-ZT-Decision-ID"] = did_ or ""
        for h in PASS_THROUGH_HEADERS:
            for k, v in up.headers.items():
                if k.lower() == h.lower():
                    out.headers[h] = v
        return out

    return app
