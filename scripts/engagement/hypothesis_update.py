#!/usr/bin/env python3
"""hypothesis_update — engagement state (Step 2).

    python scripts/engagement/hypothesis_update.py hyp-xxxxxxxxxx --status investigating

Thin wrapper: forwards to `ctf-recon hypothesis update` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["update"]
    return delegate_to_cli("hypothesis")


if __name__ == "__main__":
    sys.exit(main())
