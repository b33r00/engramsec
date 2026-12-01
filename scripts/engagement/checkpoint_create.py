#!/usr/bin/env python3
"""checkpoint_create — engagement state (Step 2).

    python scripts/engagement/checkpoint_create.py --reason completion

Thin wrapper: forwards to `ctf-recon checkpoint create` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["create"]
    return delegate_to_cli("checkpoint")


if __name__ == "__main__":
    sys.exit(main())
