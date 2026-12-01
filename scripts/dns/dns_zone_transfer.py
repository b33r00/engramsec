#!/usr/bin/env python3
"""dns_zone_transfer — explicit AXFR test against a domain's nameservers.

    python scripts/dns/dns_zone_transfer.py zonetransfer.me
    python scripts/dns/dns_zone_transfer.py --nameserver 127.0.0.1 --port 5354 example.lab
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import dns


def _add_args(p):
    p.add_argument("domain")
    p.add_argument("--nameserver", help="test this nameserver instead of the domain's NS")
    p.add_argument("--port", type=int, default=53)


def main() -> int:
    return run_script(
        _add_args,
        lambda a: dns.dns_zone_transfer(a.domain, nameserver=a.nameserver, port=a.port),
        __doc__,
    )


if __name__ == "__main__":
    sys.exit(main())
