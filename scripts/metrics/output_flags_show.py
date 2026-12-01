#!/usr/bin/env python3
"""output_flags_show — usage metrics / output flags (Step 3).

    python scripts/metrics/output_flags_show.py flg-xxxxxxxxxxxx

Thin wrapper: forwards to `ctf-recon output-flags show` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["show"]
    return delegate_to_cli("output-flags")


if __name__ == "__main__":
    sys.exit(main())
