"""Protected resource 2: project File Service (upload / download / delete).

Same enforcement contract as the Research API: a valid single-use PEP
assertion bound to this service, method, path, resource and action.
File names are validated and paths are resolved inside the storage root to
prevent traversal. A SHA-256 digest is returned on upload and download.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from flask import Flask, Response, g, jsonify, request

from ..common import assertion as zassert
from ..common import keys, tokens
from ..common.config import Settings
from ..common.seclog import SecurityLogger
from ..common.webutil import error, init_app

SERVICE = "file-service"
_FOLDER = re.compile(r"^[a-z0-9-]{1,32}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def storage_root(settings: Settings) -> Path:
    return settings.data_dir / "files"


def create_app(settings: Settings) -> Flask:
    app = Flask(__name__)
    init_app(app, SERVICE)
    app.config["MAX_CONTENT_LENGTH"] = settings.max_upload_bytes
    clock = settings.clock
    root = storage_root(settings).resolve()
    root.mkdir(parents=True, exist_ok=True)
    log = SecurityLogger(SERVICE, settings.logs_dir / "file-service.jsonl", clock)
    verifier = zassert.AssertionVerifier(SERVICE, keys.load_public(settings.keys_dir, "pep"), clock)

    def safe_path(folder: str, name: str | None = None) -> Path | None:
        if not _FOLDER.match(folder) or (name is not None and (not _NAME.match(name) or ".." in name)):
            return None
        p = (root / folder / name).resolve() if name else (root / folder).resolve()
        return p if root in p.parents or p == root / folder else None

    def authorize(action: str, folder: str):
        res = f"files:folder:{folder}"
        try:
            return verifier.verify(request.headers.get(zassert.ASSERTION_HEADER), method=request.method,
                                   path=request.path, action=action, resource=res)
        except tokens.TokenError as exc:
            event = "BYPASS_ATTEMPT" if exc.code == "ASSERTION_MISSING" else "ASSERTION_REJECTED"
            log.event(event, result="failure", resource=res, action=action, reason_code=exc.code,
                      request_id=g.request_id, peer=request.remote_addr)
            return None

    @app.get("/files/<folder>")
    def list_files(folder: str):
        c = authorize("list", folder)
        if not c:
            return error(401, "enforcement_assertion_required")
        d = safe_path(folder)
        if d is None:
            return error(400, "invalid_path")
        items = sorted(p.name for p in d.iterdir() if p.is_file()) if d.is_dir() else []
        log.event("RESOURCE_ACCESS", result="success", actor=c["sub"], resource=f"files:folder:{folder}",
                  action="list", request_id=g.request_id, decision_id=c["decision_id"])
        return jsonify(folder=folder, files=items)

    @app.get("/files/<folder>/<name>")
    def download(folder: str, name: str):
        c = authorize("download", folder)
        if not c:
            return error(401, "enforcement_assertion_required")
        p = safe_path(folder, name)
        if p is None:
            return error(400, "invalid_path")
        if not p.is_file():
            return error(404, "not_found")
        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        log.event("RESOURCE_ACCESS", result="success", actor=c["sub"], resource=f"files:folder:{folder}",
                  action="download", request_id=g.request_id, decision_id=c["decision_id"], file=name,
                  sha256=digest)
        resp = Response(data, content_type="application/octet-stream")
        resp.headers["X-Content-SHA256"] = digest
        return resp

    @app.put("/files/<folder>/<name>")
    def upload(folder: str, name: str):
        c = authorize("upload", folder)
        if not c:
            return error(401, "enforcement_assertion_required")
        p = safe_path(folder, name)
        if p is None:
            return error(400, "invalid_path")
        data = request.get_data()
        if not data:
            return error(400, "empty_upload")
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".part")
        tmp.write_bytes(data)
        tmp.replace(p)
        digest = hashlib.sha256(data).hexdigest()
        log.event("RESOURCE_MODIFY", result="success", actor=c["sub"], resource=f"files:folder:{folder}",
                  action="upload", request_id=g.request_id, decision_id=c["decision_id"], file=name,
                  bytes=len(data), sha256=digest)
        return jsonify(status="stored", folder=folder, file=name, bytes=len(data), sha256=digest), 201

    @app.delete("/files/<folder>/<name>")
    def delete(folder: str, name: str):
        c = authorize("delete", folder)
        if not c:
            return error(401, "enforcement_assertion_required")
        p = safe_path(folder, name)
        if p is None:
            return error(400, "invalid_path")
        if not p.is_file():
            return error(404, "not_found")
        p.unlink()
        log.event("RESOURCE_MODIFY", result="success", actor=c["sub"], resource=f"files:folder:{folder}",
                  action="delete", request_id=g.request_id, decision_id=c["decision_id"], file=name)
        return jsonify(status="deleted", folder=folder, file=name)

    return app
