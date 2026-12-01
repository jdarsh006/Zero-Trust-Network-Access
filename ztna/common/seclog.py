"""Structured security-event logging (JSON Lines).

Every event carries: timestamp, service, event_type, actor, resource, action,
decision, result, reason_code and request_id. Values whose key looks like a
credential are replaced with "[REDACTED]" before writing, so tokens,
passwords, OTPs and keys never reach the log even if passed by mistake.
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_SENSITIVE = re.compile(
    r"(password|passwd|secret|token|otp|authorization|proof|private|assertion|refresh|cookie)",
    re.IGNORECASE,
)
_REDACTED = "[REDACTED]"


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (_REDACTED if _SENSITIVE.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds")


class SecurityLogger:
    def __init__(self, service: str, path: Path, clock: Callable[[], float]):
        self.service = service
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self._lock = threading.Lock()

    def event(
        self,
        event_type: str,
        *,
        result: str,
        actor: str | None = None,
        resource: str | None = None,
        action: str | None = None,
        decision: str | None = None,
        reason_code: str | None = None,
        request_id: str | None = None,
        **details: Any,
    ) -> dict:
        ts = self.clock()
        record = {
            "ts": iso(ts),
            "epoch": round(ts, 3),
            "service": self.service,
            "event_type": event_type,
            "actor": actor,
            "resource": resource,
            "action": action,
            "decision": decision,
            "result": result,
            "reason_code": reason_code,
            "request_id": request_id,
        }
        if details:
            record["details"] = redact(details)
        line = json.dumps(record, sort_keys=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record

    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
