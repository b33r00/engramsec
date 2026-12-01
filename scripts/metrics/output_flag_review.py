#!/usr/bin/env python3
"""output_flag_review — usage metrics / output flags (Step 3).

    python scripts/metrics/output_flag_review.py flg-xxxxxxxxxxxx false_positive --note 'custom 404 page'

Thin wrapper: forwards to `ctf-recon output-flags review` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["review"]
    return delegate_to_cli("output-flags")


if __name__ == "__main__":
    sys.exit(main())
