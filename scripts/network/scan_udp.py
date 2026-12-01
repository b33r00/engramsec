#!/usr/bin/env python3
"""scan_udp — UDP scan of the top-N ports (slow; kept separate so it can be skipped).

    python scripts/network/scan_udp.py 10.10.10.3 --top 50
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import recon


def _add_args(p):
    p.add_argument("target", help="IP or host")
    p.add_argument("--top", type=int, default=100, help="number of top UDP ports (default: 100)")


def main() -> int:
    return run_script(_add_args, lambda a: recon.scan_udp(a.target, a.top), __doc__)


if __name__ == "__main__":
    sys.exit(main())
