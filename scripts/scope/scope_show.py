#!/usr/bin/env python3
"""scope_show — central scope policy.

    python scripts/scope/scope_show.py

Thin wrapper: forwards to `ctf-recon scope show` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["show"]
    return delegate_to_cli("scope")


if __name__ == "__main__":
    sys.exit(main())
