#!/usr/bin/env python3
"""artifact_search — read-only artifact retrieval.

    python scripts/artifacts/artifact_search.py 'Server: Apache'

Thin wrapper: forwards to `ctf-recon artifact search` (same core as the MCP tool).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    sys.argv[1:1] = ["search"]
    return delegate_to_cli("artifact")


if __name__ == "__main__":
    sys.exit(main())
