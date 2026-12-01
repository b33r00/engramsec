#!/usr/bin/env python3
"""hypothesis_add — engagement state (Step 2).

    python scripts/engagement/hypothesis_add.py 'Backup share leaks creds' --target 10.0.0.5:445

Thin wrapper: forwards to `ctf-recon hypothesis add` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["add"]
    return delegate_to_cli("hypothesis")


if __name__ == "__main__":
    sys.exit(main())
