#!/usr/bin/env python3
"""http_repeat — controlled, sanitized replay of a captured request.

    python scripts/web/http_repeat.py --evidence-id ev-xxxxxxxxxxxxxxxx
    python scripts/web/http_repeat.py --raw-file req.txt --base-url http://10.10.10.3

Thin wrapper: forwards to `ctf-recon http-repeat` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("http-repeat")


if __name__ == "__main__":
    sys.exit(main())
