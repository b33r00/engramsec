#!/usr/bin/env python3
"""artifact_list — read-only artifact retrieval.

    python scripts/artifacts/artifact_list.py --kind http --limit 10

Thin wrapper: forwards to `ctf-recon artifact list` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["list"]
    return delegate_to_cli("artifact")


if __name__ == "__main__":
    sys.exit(main())
