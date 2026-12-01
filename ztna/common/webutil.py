"""Small Flask helpers shared by all services."""
from __future__ import annotations

import re
import secrets

from flask import Flask, g, jsonify, request

REQUEST_ID_HEADER = "X-Request-ID"
_RID = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")


def init_app(app: Flask, service: str) -> None:
    app.config["SERVICE_NAME"] = service

    @app.before_request
    def _request_id():
        rid = request.headers.get(REQUEST_ID_HEADER, "")
        g.request_id = rid if _RID.match(rid) else "req-" + secrets.token_hex(8)

    @app.after_request
    def _headers(resp):
        resp.headers[REQUEST_ID_HEADER] = g.get("request_id", "")
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/healthz")
    def _health():
        return jsonify(status="ok", service=service)

    @app.errorhandler(404)
    def _nf(_e):
        return error(404, "not_found")

    @app.errorhandler(405)
    def _na(_e):
        return error(405, "method_not_allowed")

    @app.errorhandler(413)
    def _tl(_e):
        return error(413, "payload_too_large")

    @app.errorhandler(500)
    def _ise(_e):
        # Never leak stack traces or internal state to callers.
        return error(500, "internal_error")


def error(status: int, code: str, **extra):
    body = {"error": code, "request_id": g.get("request_id")}
    body.update(extra)
    return jsonify(body), status


def bearer_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip() or None
    return None
