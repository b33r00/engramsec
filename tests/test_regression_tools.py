#!/usr/bin/env python3
"""Regression tests for the existing Nmap, HTTP and DNS modules (P4 req 10).

Proves the evidence/findings work did not change prior tool behavior: the tools
still run, keep their output schema and mode/scope/policy semantics, and the new
observe/attach_to parameters are NO-OP by default (no finding created, no
finding_id key, no engagement required).
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
# isolate any accidental session writes
import os
os.environ["PENTEST_MCP_SESSIONS_DIR"] = tempfile.mkdtemp(prefix="reg-")

from config import load_config, set_config
from tools import recon, web, dns

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def ctf():
    set_config(load_config(mode="ctf", scope=["127.0.0.1", "localhost"]))  # v1.0.1: CTF scope is enforced


# ---- nmap ----

def test_nmap_regression():
    print("\n[nmap module]")
    ctf()
    r = asyncio.run(recon.scan_quick("127.0.0.1"))
    check("scan_quick ran", r["status"] == "ran", r.get("status"))
    check("schema intact (result.cmd)", isinstance(r.get("result", {}).get("cmd"), list))
    check("tool_used nmap/rustscan/masscan", r.get("tool_used") in ("nmap", "rustscan", "masscan"))
    check("observe/attach_to NO-OP by default (no finding_id)", "finding_id" not in r)
    r2 = asyncio.run(recon.scan_tcp("127.0.0.1", profile="top100"))
    check("scan_tcp ran", r2["status"] == "ran")
    # bugbounty policy unchanged
    set_config(load_config(mode="bugbounty", scope=["127.0.0.0/8"]))
    bad = asyncio.run(recon.nmap_scan("127.0.0.1", ports="--top-ports 5", extra_args="-A -T5"))
    check("bugbounty nmap allowlist still denies -A/-T5", bad["status"] == "denied", bad.get("status"))
    oos = asyncio.run(recon.scan_quick("8.8.8.8"))
    check("bugbounty out-of-scope still denied", oos["status"] == "denied", oos.get("status"))
    good = asyncio.run(recon.scan_quick("127.0.0.1"))
    check("bugbounty in-scope still runs", good["status"] == "ran")


# ---- http ----

def test_http_regression():
    print("\n[http module]")
    ctf()
    r = asyncio.run(web.http_probe("http://127.0.0.1/"))
    check("http_probe ran", r["status"] == "ran", r.get("status"))
    check("schema intact (result.cmd)", isinstance(r.get("result", {}).get("cmd"), list))
    check("tool_used httpx/curl", r.get("tool_used") in ("httpx", "curl"))
    check("observe/attach_to NO-OP by default (no finding_id)", "finding_id" not in r)
    # scope enforcement unchanged
    set_config(load_config(mode="bugbounty", scope=["10.0.0.0/8"]))
    d = asyncio.run(web.http_probe("http://8.8.8.8/"))
    check("bugbounty out-of-scope http denied", d["status"] == "denied", d.get("status"))


# ---- dns ----

def test_dns_regression():
    print("\n[dns module]")
    ctf()
    look = asyncio.run(dns.dns_lookup("localhost", types=["A"]))
    check("dns_lookup ran", look["status"] == "ran", look.get("status"))
    check("record schema intact", "record" in look and "dns_records" in look["record"])
    check("observe/attach_to NO-OP by default (no finding_id)", "finding_id" not in look)
    res = asyncio.run(dns.dns_resolve(["localhost", "LOCALHOST", "localhost."]))
    check("dns_resolve dedup intact", res["count"] == 1, f"count={res['count']}")
    check("dns_resolve socket fallback intact", res["tool_used"] in ("dnsx", "python-socket"))
    # empty-scope fail-closed unchanged
    set_config(load_config(mode="bugbounty", scope=[]))
    den = asyncio.run(dns.dns_lookup("example.com"))
    check("empty-scope dns_lookup denied", den["status"] == "denied", den.get("status"))


def main():
    print("=" * 70)
    print("Regression: existing Nmap / HTTP / DNS modules")
    print("=" * 70)
    for t in [test_nmap_regression, test_http_regression, test_dns_regression]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback; traceback.print_exc()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
