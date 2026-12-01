#!/usr/bin/env python3
"""artifact_related — SQLite artifact index (Step 4).

    python scripts/artifacts/artifact_related.py --help

Thin wrapper: forwards to `ctf-recon artifact related` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["related"]
    return delegate_to_cli("artifact")


if __name__ == "__main__":
    sys.exit(main())
