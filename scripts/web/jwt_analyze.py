#!/usr/bin/env python3
"""jwt_analyze — passive JWT decode/inspection (no brute force, no forgery).

    python scripts/web/jwt_analyze.py eyJhbGciOi...
    python scripts/web/jwt_analyze.py --evidence-id ev-xxxx

Thin wrapper: forwards to `ctf-recon jwt-analyze` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("jwt-analyze")


if __name__ == "__main__":
    sys.exit(main())
