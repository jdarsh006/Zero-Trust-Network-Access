"""Protected resource 1: Research Data API (datasets with sensitivity labels).

Accepts only requests carrying a valid PEP assertion whose resource and
action match the operation actually being performed. Direct calls (bypassing
the PEP), forged assertions and replayed assertions are rejected and logged.
"""
from __future__ import annotations

import json
import re

from flask import Flask, g, jsonify, request

from ..common import assertion as zassert
from ..common import keys, tokens
from ..common.config import Settings
from ..common.db import Database
from ..common.seclog import SecurityLogger
from ..common.webutil import error, init_app

SERVICE = "research-api"
_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS datasets(
  dataset_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  sensitivity TEXT NOT NULL,
  project TEXT,
  content TEXT NOT NULL,
  updated_by TEXT,
  updated_at REAL
);
"""


def open_db(settings: Settings) -> Database:
    return Database(settings.data_dir / "research.db", SCHEMA)


def create_app(settings: Settings) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
    clock = settings.clock
    db = open_db(settings)
    log = SecurityLogger(SERVICE, settings.logs_dir / "research-api.jsonl", clock)
    verifier = zassert.AssertionVerifier(SERVICE, keys.load_public(settings.keys_dir, "pep"), clock)
    app.config["DB"] = db

    def authorize(action: str, resource: str):
        try:
            return verifier.verify(request.headers.get(zassert.ASSERTION_HEADER), method=request.method,
                                   path=request.path, action=action, resource=resource)
        except tokens.TokenError as exc:
            event = "BYPASS_ATTEMPT" if exc.code == "ASSERTION_MISSING" else "ASSERTION_REJECTED"
            log.event(event, result="failure", resource=resource, action=action, reason_code=exc.code,
                      request_id=g.request_id, peer=request.remote_addr)
            return None

    @app.get("/datasets")
    def list_datasets():
        c = authorize("list", "research:catalog")
        if not c:
            return error(401, "enforcement_assertion_required")
        rows = db.query("SELECT dataset_id, title, sensitivity, project FROM datasets ORDER BY dataset_id")
        log.event("RESOURCE_ACCESS", result="success", actor=c["sub"], resource="research:catalog",
                  action="list", request_id=g.request_id, decision_id=c["decision_id"])
        return jsonify(datasets=rows)

    @app.get("/datasets/<ds>")
    def read_dataset(ds: str):
        res = f"research:dataset:{ds}"
        c = authorize("read", res)
        if not c:
            return error(401, "enforcement_assertion_required")
        row = db.query_one("SELECT * FROM datasets WHERE dataset_id=?", (ds,))
        if not row:
            return error(404, "not_found")
        row["content"] = json.loads(row["content"])
        log.event("RESOURCE_ACCESS", result="success", actor=c["sub"], resource=res, action="read",
                  request_id=g.request_id, decision_id=c["decision_id"])
        return jsonify(row)

    @app.put("/datasets/<ds>")
    def write_dataset(ds: str):
        res = f"research:dataset:{ds}"
        c = authorize("write", res)
        if not c:
            return error(401, "enforcement_assertion_required")
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("content"), (dict, list)):
            return error(400, "content_required")
        cur = db.execute(
            "UPDATE datasets SET content=?, updated_by=?, updated_at=? WHERE dataset_id=?",
            (json.dumps(body["content"]), c["sub"], clock(), ds),
        )
        if cur.rowcount == 0:
            return error(404, "not_found")
        log.event("RESOURCE_MODIFY", result="success", actor=c["sub"], resource=res, action="write",
                  request_id=g.request_id, decision_id=c["decision_id"])
        return jsonify(status="updated", dataset_id=ds)

    @app.delete("/datasets/<ds>")
    def delete_dataset(ds: str):
        res = f"research:dataset:{ds}"
        c = authorize("delete", res)
        if not c:
            return error(401, "enforcement_assertion_required")
        cur = db.execute("DELETE FROM datasets WHERE dataset_id=?", (ds,))
        if cur.rowcount == 0:
            return error(404, "not_found")
        log.event("RESOURCE_MODIFY", result="success", actor=c["sub"], resource=res, action="delete",
                  request_id=g.request_id, decision_id=c["decision_id"])
        return jsonify(status="deleted", dataset_id=ds)

    return app
