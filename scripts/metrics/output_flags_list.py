#!/usr/bin/env python3
"""output_flags_list — usage metrics / output flags (Step 3).

    python scripts/metrics/output_flags_list.py --type fake_404

Thin wrapper: forwards to `ctf-recon output-flags list` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["list"]
    return delegate_to_cli("output-flags")


if __name__ == "__main__":
    sys.exit(main())
