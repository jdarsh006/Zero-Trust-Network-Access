"""Run one service:  python -m ztna.run <idp|pip|pdp|research-api|file-service|pep>"""
from __future__ import annotations

import sys

from werkzeug.serving import run_simple

from .common.config import Settings
from .lab.stack import SERVICES, build_http_app


def main(argv: list[str] | None = None) -> None:
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) != 1 or argv[0] not in SERVICES:
        raise SystemExit(f"usage: python -m ztna.run <{'|'.join(SERVICES)}>")
    name = argv[0]
    settings = Settings.from_env()
    app = build_http_app(name, settings)
    # Laboratory server. TLS/mTLS between components is a documented deployment
    # assumption (see docs/ARCHITECTURE.md); services bind to loopback by default.
    run_simple(settings.host, settings.ports[name], app, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
