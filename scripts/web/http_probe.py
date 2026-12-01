#!/usr/bin/env python3
"""http_probe — HTTP status / title / tech / server header (httpx, curl fallback).

    python scripts/web/http_probe.py http://10.10.10.3/
    python scripts/web/http_probe.py 10.10.10.3:8080
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
from tools import web


def _add_args(p):
    p.add_argument("target", help="host, URL, or host:port")


def main() -> int:
    return run_script(_add_args, lambda a: web.http_probe(a.target), __doc__)


if __name__ == "__main__":
    sys.exit(main())
