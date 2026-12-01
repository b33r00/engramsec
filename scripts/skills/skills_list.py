#!/usr/bin/env python3
"""skills_list — native Claude Code skills / context budget (Step 5).

    python scripts/skills/skills_list.py --for-mode ctf

Thin wrapper: forwards to `ctf-recon skills list` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["list"]
    return delegate_to_cli("skills")


if __name__ == "__main__":
    sys.exit(main())
