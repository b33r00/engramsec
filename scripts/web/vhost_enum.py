#!/usr/bin/env python3
"""vhost_enum — Host-header virtual host discovery with fingerprint comparison.

    python scripts/web/vhost_enum.py http://10.10.10.3/ --domain target.htb
    python scripts/web/vhost_enum.py http://10.10.10.3/ --candidates dev.target.htb,admin.target.htb

Thin wrapper: forwards to `ctf-recon vhost-enum` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("vhost-enum")


if __name__ == "__main__":
    sys.exit(main())
