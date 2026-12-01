#!/usr/bin/env python3
"""methodology_mark — P8 methodology engine (guidance only; never executes tools).

    python scripts/methodology/methodology_mark.py ctf.network.smb-enumeration completed --note 'shares reviewed'

Thin wrapper: forwards to `ctf-recon methodology mark` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["mark"]
    return delegate_to_cli("methodology")


if __name__ == "__main__":
    sys.exit(main())
