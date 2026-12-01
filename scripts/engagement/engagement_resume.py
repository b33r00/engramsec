#!/usr/bin/env python3
"""engagement_resume — engagement state (Step 2).

    python scripts/engagement/engagement_resume.py

Thin wrapper: forwards to `ctf-recon engagement resume` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["resume"]
    return delegate_to_cli("engagement")


if __name__ == "__main__":
    sys.exit(main())
