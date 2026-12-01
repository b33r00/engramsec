#!/usr/bin/env python3
"""methodology_next — P8 methodology engine (guidance only; never executes tools).

    python scripts/methodology/methodology_next.py --tree tree.network-services

Thin wrapper: forwards to `ctf-recon methodology next` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["next"]
    return delegate_to_cli("methodology")


if __name__ == "__main__":
    sys.exit(main())
