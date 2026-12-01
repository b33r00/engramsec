#!/usr/bin/env python3
"""screenshot_capture — screenshot into evidence (gowitness/chromium/firefox).

    python scripts/web/screenshot_capture.py http://10.10.10.3/

Thin wrapper: forwards to `ctf-recon screenshot` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("screenshot")


if __name__ == "__main__":
    sys.exit(main())
