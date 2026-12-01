#!/usr/bin/env python3
"""scan_quick — fast top-100 TCP service scan (first look).

    python scripts/network/scan_quick.py 10.10.10.3
    python scripts/network/scan_quick.py --mode bugbounty --scope 10.10.14.0/24 10.10.14.5
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import recon


def _add_args(p):
    p.add_argument("target", help="IP, host, or CIDR")


def main() -> int:
    return run_script(_add_args, lambda a: recon.scan_quick(a.target), __doc__)


if __name__ == "__main__":
    sys.exit(main())
