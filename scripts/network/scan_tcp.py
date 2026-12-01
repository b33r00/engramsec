#!/usr/bin/env python3
"""scan_tcp — TCP scan with a configurable range (-sV -sC).

    python scripts/network/scan_tcp.py 10.10.10.3 --profile all
    python scripts/network/scan_tcp.py 10.10.10.3 --profile -p22,80,443
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import recon


def _add_args(p):
    p.add_argument("target", help="IP, host, or CIDR")
    p.add_argument("--profile", default="top1000",
                   help="top100 | top1000 | all | any raw nmap port flag (default: top1000)")


def main() -> int:
    return run_script(_add_args, lambda a: recon.scan_tcp(a.target, a.profile), __doc__)


if __name__ == "__main__":
    sys.exit(main())
