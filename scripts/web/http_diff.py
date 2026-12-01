#!/usr/bin/env python3
"""http_diff — compare two HTTP responses (stored as evidence).

    python scripts/web/http_diff.py --url-a http://t/a --url-b http://t/b
    python scripts/web/http_diff.py --a ev-aaaa --b ev-bbbb

Thin wrapper: forwards to `ctf-recon http-diff` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("http-diff")


if __name__ == "__main__":
    sys.exit(main())
