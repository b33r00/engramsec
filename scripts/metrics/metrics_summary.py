#!/usr/bin/env python3
"""metrics_summary — usage metrics / output flags (Step 3).

    python scripts/metrics/metrics_summary.py

Thin wrapper: forwards to `ctf-recon metrics summary` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["summary"]
    return delegate_to_cli("metrics")


if __name__ == "__main__":
    sys.exit(main())
