#!/usr/bin/env python3
"""snmp_enum — P7 service enumeration (read-only).

    SNMP_COMM=... python scripts/services/snmp_enum.py 10.10.10.3 --community-env SNMP_COMM

Thin wrapper: forwards to `ctf-recon snmp-enum` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("snmp-enum")


if __name__ == "__main__":
    sys.exit(main())
