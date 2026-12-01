"""Create the laboratory: keys, databases, synthetic identities/devices/data, policy v1.

    python scripts/setup_lab.py [--overwrite]

Writes generated lab passwords/TOTP seeds to $ZT_HOME/lab/credentials.json.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ztna.common.config import Settings  # noqa: E402
from ztna.lab.setup import setup_lab  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--overwrite", action="store_true", help="delete and rebuild an existing lab")
    ap.add_argument("--policy", default=str(ROOT / "config" / "policy.json"))
    args = ap.parse_args()
    settings = Settings.from_env()
    creds = setup_lab(settings, Path(args.policy), overwrite=args.overwrite)
    print(f"Lab created in {settings.home}")
    print(f"  users:   {', '.join(creds['users'])}")
    print(f"  devices: {', '.join(creds['devices'])}")
    print(f"  policy:  v{creds['policy']['version']} sha256={creds['policy']['sha256'][:16]}...")
    print(f"  lab credentials (synthetic, never commit): {settings.lab_dir / 'credentials.json'}")


if __name__ == "__main__":
    main()
