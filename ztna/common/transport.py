"""Service-to-service transport.

``ServiceClient`` talks to another component either over HTTP (normal
operation) or directly to its Flask app object (in-process test lab). The
calling code is identical in both cases, so the integration tests exercise
exactly the same request path as the live deployment.
"""
from __future__ import annotations

import json as _json
from dataclasses import dataclass, field
from typing import Any

import requests


class ServiceUnavailable(Exception):
    pass


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        if not self.body:
            return None
        try:
            return _json.loads(self.body)
        except ValueError:
            return None

    @property
    def content_type(self) -> str:
        for k, v in self.headers.items():
            if k.lower() == "content-type":
                return v
        return "application/octet-stream"


class ServiceClient:
    def __init__(self, name: str, *, base_url: str | None = None, app: Any = None, timeout: float = 3.0):
        if (base_url is None) == (app is None):
            raise ValueError("exactly one of base_url or app is required")
        self.name = name
        self.base_url = base_url.rstrip("/") if base_url else None
        self.app = app
        self.timeout = timeout
        self.available = True  # tests may flip this to simulate an outage
        self._session = requests.Session() if base_url else None

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        query: dict[str, Any] | None = None,
    ) -> Response:
        if not self.available:
            raise ServiceUnavailable(f"{self.name} unavailable (simulated)")
        headers = dict(headers or {})
        if json is not None:
            data = _json.dumps(json).encode()
            headers.setdefault("Content-Type", "application/json")
        if self.app is not None:
            client = self.app.test_client()
            resp = client.open(path, method=method, data=data, headers=headers, query_string=query)
            return Response(resp.status_code, resp.get_data(), dict(resp.headers))
        try:
            r = self._session.request(  # type: ignore[union-attr]
                method, self.base_url + path, data=data, headers=headers, params=query, timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise ServiceUnavailable(f"{self.name}: {exc.__class__.__name__}") from exc
        return Response(r.status_code, r.content, dict(r.headers))

    def get(self, path: str, **kw) -> Response:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> Response:
        return self.request("POST", path, **kw)

    def put(self, path: str, **kw) -> Response:
        return self.request("PUT", path, **kw)

    def delete(self, path: str, **kw) -> Response:
        return self.request("DELETE", path, **kw)
