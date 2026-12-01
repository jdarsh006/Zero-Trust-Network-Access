"""Start all six services as separate processes and wait until healthy.

    python scripts/run_all.py          # Ctrl+C stops everything
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ztna.common.config import Settings  # noqa: E402
from ztna.lab.stack import SERVICES  # noqa: E402


def main() -> None:
    settings = Settings.from_env()
    if not (settings.keys_dir / "pep_private.pem").exists():
        raise SystemExit("lab not initialised - run: python scripts/setup_lab.py")
    procs: dict[str, subprocess.Popen] = {}
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    for name in SERVICES:
        out = open(settings.logs_dir / f"{name}.stdout.log", "ab")
        procs[name] = subprocess.Popen([sys.executable, "-m", "ztna.run", name], cwd=ROOT, env=env,
                                       stdout=out, stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    pending = set(SERVICES)
    while pending and time.time() < deadline:
        for name in list(pending):
            try:
                if requests.get(settings.url(name) + "/healthz", timeout=0.5).status_code == 200:
                    pending.discard(name)
            except requests.RequestException:
                pass
        time.sleep(0.2)
    for name in SERVICES:
        state = "DOWN" if name in pending else "up"
        print(f"  {name:13s} {settings.url(name):28s} {state}")
    if pending:
        for p in procs.values():
            p.terminate()
        raise SystemExit(f"services failed to start: {sorted(pending)} (see {settings.logs_dir}/*.stdout.log)")
    print("All services running. PEP (client entry point):", settings.url("pep"), "- Ctrl+C to stop.")

    def stop(*_):
        for p in procs.values():
            p.terminate()
        for p in procs.values():
            p.wait(timeout=5)
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        for name, p in procs.items():
            if p.poll() is not None:
                print(f"{name} exited with {p.returncode}; stopping")
                stop()
        time.sleep(1)


if __name__ == "__main__":
    main()
