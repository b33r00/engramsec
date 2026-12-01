#!/usr/bin/env python3
"""dns_resolve — bulk hostname resolution (dnsx, python-socket fallback).

    python scripts/dns/dns_resolve.py a.example.com b.example.com
    python scripts/dns/dns_resolve.py --file hosts.txt
    cat hosts.txt | python scripts/dns/dns_resolve.py -
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import dns


def _add_args(p):
    p.add_argument("hosts", nargs="*", help="hostnames (or '-' to read stdin)")
    p.add_argument("--file", help="read hostnames from this file (one per line)")


def main() -> int:
    def core(a):
        hosts = list(a.hosts)
        if a.file:
            hosts += Path(a.file).expanduser().read_text().splitlines()
        if hosts == ["-"] or (not hosts and not a.file):
            hosts = sys.stdin.read().splitlines()
        return dns.dns_resolve(hosts)
    return run_script(_add_args, core, __doc__)


if __name__ == "__main__":
    sys.exit(main())
