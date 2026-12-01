#!/usr/bin/env python3
"""metrics_export — usage metrics / output flags (Step 3).

    python scripts/metrics/metrics_export.py --fmt csv

Thin wrapper: forwards to `ctf-recon metrics export` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["export"]
    return delegate_to_cli("metrics")


if __name__ == "__main__":
    sys.exit(main())
