#!/usr/bin/env python3
"""skills_validate — native Claude Code skills / context budget (Step 5).

    python scripts/skills/skills_validate.py

Thin wrapper: forwards to `ctf-recon skills validate` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["validate"]
    return delegate_to_cli("skills")


if __name__ == "__main__":
    sys.exit(main())
