#!/usr/bin/env python3
"""Phase 3 DNS/subdomain test suite (self-contained; no pytest needed).

    .venv/bin/python tests/test_phase3_dns.py

Covers: scope matching + boundaries, empty-scope fail-closed, wildcard DNS
detection, CNAME scope violations, duplicate elimination, missing-dependency
fallback, timeout handling, AXFR against a controlled local DNS lab, three-
interface parity (core / CLI / standalone script), and regression of the
Phase 1 scanners.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import os
import tempfile
os.environ["PENTEST_MCP_SESSIONS_DIR"] = tempfile.mkdtemp(prefix="p3-")  # isolate trace/evidence writes

import config as configmod
from config import load_config, set_config
from tools import dns, recon
from tests.dns_lab import DnsLab

PASS, FAIL, SKIP = [], [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def ctf():
    # v1.0.1: CTF scope is enforced — the local lab is authorized explicitly
    set_config(load_config(mode="ctf", scope=["127.0.0.1", "localhost"]))


def bb(scope):
    set_config(load_config(mode="bugbounty", scope=scope))


# --- fake resolver for deterministic tests ---

class FakeDig:
    """Replaces dns._dig_short with canned answers keyed by (name, rrtype)."""
    def __init__(self, table):
        self.table = table  # {(name, rrtype): [values]}
    async def __call__(self, name, rrtype, nameserver=None, port=None, timeout=10):
        vals = self.table.get((dns._norm(name), rrtype), [])
        return {"values": list(vals), "tool": "fake", "status": "ok"}


# =========================================================================

def test_scope_matching():
    print("\n[scope matching + boundaries]")
    c = load_config(mode="bugbounty", scope=["10.10.14.0/24", "example.com", "*.corp.example.com"])
    check("exact host in scope", c.in_scope("example.com"))
    check("subdomain suffix in scope", c.in_scope("api.example.com"))
    check("wildcard entry matches sub", c.in_scope("x.corp.example.com"))
    check("unrelated host out", not c.in_scope("evil.com"))
    check("CIDR member in scope", c.in_scope("10.10.14.5"))
    check("CIDR boundary .0 in scope", c.in_scope("10.10.14.0"))
    check("CIDR boundary .255 in scope", c.in_scope("10.10.14.255"))
    check("CIDR just outside out", not c.in_scope("10.10.15.1"))
    check("URL reduced to host", c.in_scope("https://api.example.com:8443/x"))
    check("scope_status in_scope", c.scope_status("example.com") == "in_scope")
    check("scope_status out_of_scope", c.scope_status("evil.com") == "out_of_scope")
    ctf_c = load_config(mode="ctf")  # v1.0.1: CTF without any scope fails closed
    check("ctf without scope: out_of_scope (enforced)", ctf_c.scope_status("anything.com") == "out_of_scope")
    check("ctf without scope: nothing authorized", not ctf_c.in_scope("evil.com"))
    ctf_s = load_config(mode="ctf", scope=["box.htb"])
    check("ctf exact host in scope", ctf_s.in_scope("box.htb"))
    check("ctf: no implied subdomains", not ctf_s.in_scope("dev.box.htb"))


def test_empty_scope_fail_closed():
    print("\n[empty scope fail-closed (bugbounty)]")
    bb([])
    r1 = asyncio.run(dns.subdomain_enum("example.com"))
    check("subdomain_enum denied", r1["status"] == "denied", r1.get("status"))
    r2 = asyncio.run(dns.dns_lookup("example.com"))
    check("dns_lookup denied", r2["status"] == "denied", r2.get("status"))
    r3 = asyncio.run(dns.dns_zone_transfer("example.com"))
    check("zone_transfer denied", r3["status"] == "denied", r3.get("status"))
    r4 = asyncio.run(dns.dns_resolve(["a.example.com", "b.example.com"]))
    check("dns_resolve resolves nothing", r4["resolved_count"] == 0 and r4["skipped_out_of_scope"] == 2,
          f"resolved={r4['resolved_count']} skipped={r4['skipped_out_of_scope']}")


def test_wildcard_detection():
    print("\n[wildcard DNS detection]")
    ctf()
    orig = dns._dig_short
    try:
        # every probe resolves -> wildcard
        dns._dig_short = FakeDig({}).__call__  # empty table returns [] -> no wildcard
        w1 = asyncio.run(dns._detect_wildcard("nowild.com"))
        check("no wildcard when probe empty", w1["detected"] is False)

        class AlwaysResolve:
            async def __call__(self, name, rrtype, **k):
                return {"values": ["1.2.3.4"], "tool": "fake", "status": "ok"}
        dns._dig_short = AlwaysResolve().__call__
        w2 = asyncio.run(dns._detect_wildcard("wild.com"))
        check("wildcard detected + ip captured", w2["detected"] and w2["ips"] == ["1.2.3.4"])
    finally:
        dns._dig_short = orig


def test_cname_scope_violation():
    print("\n[CNAME scope violation]")
    bb(["example.com"])
    orig = dns._dig_short
    try:
        # in-scope host that CNAMEs to an out-of-scope destination
        dns._dig_short = FakeDig({
            ("app.example.com", "CNAME"): ["shadow.evil-out.com."],
            ("app.example.com", "A"): ["203.0.113.9"],
        }).__call__
        r = asyncio.run(dns.dns_lookup("app.example.com", types=["A", "CNAME"]))
        check("lookup ran", r["status"] == "ran")
        check("cname violation flagged", r["cname_scope_violation"] == ["shadow.evil-out.com"],
              str(r.get("cname_scope_violation")))
        analysis = {a["cname"]: a["scope_status"] for a in r["record"]["cname_analysis"]}
        check("cname dest tagged out_of_scope", analysis.get("shadow.evil-out.com") == "out_of_scope")
        check("cname dest NOT auto-authorized", not configmod.get_config().in_scope("shadow.evil-out.com"))
    finally:
        dns._dig_short = orig


def test_dedup():
    print("\n[duplicate elimination]")
    ctf()
    orig = dns._dig_short
    try:
        dns._dig_short = FakeDig({("dup.example.com", "A"): ["1.1.1.1"]}).__call__
        r = asyncio.run(dns.dns_resolve(["dup.example.com", "DUP.example.com", "dup.example.com.", "dup.example.com"]))
        check("duplicates collapsed to 1", r["count"] == 1, f"count={r['count']}")
    finally:
        dns._dig_short = orig


def test_missing_dep_fallback():
    print("\n[missing dependency fallback]")
    ctf()
    # dnsx is not installed on this host -> dns_resolve must fall back to python-socket
    r = asyncio.run(dns.dns_resolve(["localhost"]))
    check("dns_resolve used python-socket fallback", r["tool_used"] == "python-socket", r.get("tool_used"))
    check("localhost resolved via fallback", any("127.0.0.1" in rec["resolved_ips"] for rec in r["hosts"]))


def test_timeout():
    print("\n[timeout handling]")
    ctf()
    # TEST-NET-1 (192.0.2.1) is unroutable; dig must time out and return promptly, not hang
    start = time.monotonic()
    r = asyncio.run(dns._dig_short("example.com", "A", nameserver="192.0.2.1", timeout=3))
    elapsed = time.monotonic() - start
    check("timeout returned (no hang)", elapsed < 10, f"elapsed={elapsed:.1f}s")
    check("timeout yields empty values", r["values"] == [])


def test_axfr_lab():
    print("\n[AXFR against controlled local DNS lab]")
    lab = DnsLab(port=5354)
    if not lab.available():
        skip("axfr live transfer", "named/dig not available")
        return
    with lab:
        if not lab.ready():
            skip("axfr live transfer", "named did not start (port busy?)")
            return
        bb(["example.lab"])
        r = asyncio.run(dns.dns_zone_transfer("example.lab", nameserver="127.0.0.1", port=5354))
        check("transfer succeeded", r["transferred"] is True, str(r.get("nameservers_tried")))
        hosts = {rec["hostname"] for rec in r["records"]}
        check("www record extracted", "www.example.lab" in hosts, str(hosts))
        check("admin record extracted", "admin.example.lab" in hosts)
        www = next((rec for rec in r["records"] if rec["hostname"] == "www.example.lab"), None)
        check("www tagged in_scope", www and www["scope_status"] == "in_scope")
        check("www A record present", www and "10.0.0.2" in www.get("dns_records", {}).get("A", []))
        # out-of-scope domain in scope -> whole example.lab in scope; now test a DIFFERENT scope
        bb(["other.lab"])
        r2 = asyncio.run(dns.dns_zone_transfer("example.lab", nameserver="127.0.0.1", port=5354))
        check("zone out of scope => denied before transfer", r2["status"] == "denied", r2.get("status"))


def test_three_interface_parity():
    print("\n[three-interface parity: core / CLI / standalone script]")
    ctf()
    core = asyncio.run(dns.dns_resolve(["localhost"]))
    py = sys.executable

    cli = subprocess.run([py, str(REPO / "cli.py"), "dns-resolve", "localhost"],
                         capture_output=True, text=True, cwd=str(REPO))
    script = subprocess.run([py, str(REPO / "scripts/dns/dns_resolve.py"), "localhost"],
                            capture_output=True, text=True, cwd=str(REPO))
    try:
        cli_j = json.loads(cli.stdout)
        scr_j = json.loads(script.stdout)
    except ValueError:
        check("CLI/script emit JSON", False, f"cli_err={cli.stderr[:80]} scr_err={script.stderr[:80]}")
        return
    check("core == CLI count", core["count"] == cli_j["count"], f"{core['count']} vs {cli_j['count']}")
    check("core == script count", core["count"] == scr_j["count"])
    check("all three status ran", core["status"] == cli_j["status"] == scr_j["status"] == "ran")
    check("same tool_used", core["tool_used"] == cli_j["tool_used"] == scr_j["tool_used"])


def test_regression_phase1():
    print("\n[regression: Phase 1 scanners still behave]")
    ctf()
    r = asyncio.run(recon.scan_quick("127.0.0.1"))
    check("ctf scan_quick ran", r["status"] == "ran", r.get("status"))
    bb(["127.0.0.0/8"])
    bad = asyncio.run(recon.nmap_scan("127.0.0.1", ports="--top-ports 5", extra_args="-A -T5"))
    check("bugbounty nmap intrusive flags denied", bad["status"] == "denied", bad.get("status"))
    good = asyncio.run(recon.scan_quick("127.0.0.1"))
    check("bugbounty in-scope scan_quick ran", good["status"] == "ran", good.get("status"))
    oos = asyncio.run(recon.scan_quick("8.8.8.8"))
    check("bugbounty out-of-scope scan denied", oos["status"] == "denied", oos.get("status"))


def main():
    print("=" * 70)
    print("Phase 3 DNS/subdomain test suite")
    print("=" * 70)
    for t in [test_scope_matching, test_empty_scope_fail_closed, test_wildcard_detection,
              test_cname_scope_violation, test_dedup, test_missing_dep_fallback,
              test_timeout, test_axfr_lab, test_three_interface_parity,
              test_regression_phase1]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
