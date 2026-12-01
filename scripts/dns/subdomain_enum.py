#!/usr/bin/env python3
"""subdomain_enum — passive subdomain discovery (subfinder + crt.sh).

    python scripts/dns/subdomain_enum.py example.com
    python scripts/dns/subdomain_enum.py --no-resolve example.com
    python scripts/dns/subdomain_enum.py --mode bugbounty --scope example.com example.com
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import dns


def _add_args(p):
    p.add_argument("domain")
    p.add_argument("--no-resolve", action="store_true", help="discover only; don't resolve in-scope hosts")


def main() -> int:
    return run_script(_add_args, lambda a: dns.subdomain_enum(a.domain, resolve=not a.no_resolve), __doc__)


if __name__ == "__main__":
    sys.exit(main())
