#!/usr/bin/env python3
"""cve_enrich — P7 service enumeration (read-only).

    python scripts/services/cve_enrich.py --host 10.10.10.3 --port 22 --online

Thin wrapper: forwards to `ctf-recon cve-enrich` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("cve-enrich")


if __name__ == "__main__":
    sys.exit(main())
