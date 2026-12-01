#!/usr/bin/env python3
"""web_dir_scan — directory/file/extension discovery (ffuf > feroxbuster > gobuster).

    python scripts/web/web_dir_scan.py http://10.10.10.3/ --ext php,txt
    python scripts/web/web_dir_scan.py http://10.10.10.3/ --tool gobuster --scan-mode file --ext bak,old
    python scripts/web/web_dir_scan.py http://10.10.10.3/ --scan-mode ext --base-name index

Thin wrapper: forwards to `ctf-recon web-dir` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("web-dir")


if __name__ == "__main__":
    sys.exit(main())
