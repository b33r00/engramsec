#!/usr/bin/env python3
"""context_report — native Claude Code skills / context budget (Step 5).

    python scripts/skills/context_report.py

Thin wrapper: forwards to `ctf-recon context report` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["report"]
    return delegate_to_cli("context")


if __name__ == "__main__":
    sys.exit(main())
