#!/usr/bin/env python3
"""integrity_verify — evidence integrity hash chain (Step 6).

    python scripts/integrity/integrity_verify.py --full --anchor ~/anchors/eng.json

Thin wrapper: forwards to `ctf-recon integrity verify` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["verify"]
    return delegate_to_cli("integrity")


if __name__ == "__main__":
    sys.exit(main())
