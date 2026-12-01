#!/usr/bin/env python3
"""methodology_status — P8 methodology engine (guidance only; never executes tools).

    python scripts/methodology/methodology_status.py --validate

Thin wrapper: forwards to `ctf-recon methodology status` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["status"]
    return delegate_to_cli("methodology")


if __name__ == "__main__":
    sys.exit(main())
