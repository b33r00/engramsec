#!/usr/bin/env python3
"""dns_lookup — A/AAAA/CNAME/MX/NS/TXT/SOA/PTR records for one host.

    python scripts/dns/dns_lookup.py example.com
    python scripts/dns/dns_lookup.py --types A,MX,TXT example.com
    python scripts/dns/dns_lookup.py --nameserver 1.1.1.1 example.com
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import dns


def _add_args(p):
    p.add_argument("host")
    p.add_argument("--types", help="comma-separated record types (default: all)")
    p.add_argument("--nameserver", help="query this nameserver")


def main() -> int:
    def core(a):
        types = [t.strip().upper() for t in a.types.split(",")] if a.types else None
        return dns.dns_lookup(a.host, types=types, nameserver=a.nameserver)
    return run_script(_add_args, core, __doc__)


if __name__ == "__main__":
    sys.exit(main())
