#!/usr/bin/env python3
"""Local-first architecture test suite (self-contained; no pytest needed).

    .venv/bin/python tests/test_local_first.py

Proves the Pentest MCP is a local tool-orchestration framework that works with
no HTB credentials, connectivity, or metadata — HTB is an optional adapter.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

# Scrub any HTB credential for the whole test process — prove nothing needs it.
os.environ.pop("HTB_TOKEN", None)
# Step 8: tests [3], [4], [6] run real tools outside isolate_store(); without a
# throwaway store they wrote into whatever engagement sessions/_current.json
# pointed at (found writing scan_quick/dns evidence into the real val-web-1).
os.environ["PENTEST_MCP_SESSIONS_DIR"] = tempfile.mkdtemp(prefix="lf-")
os.environ.pop("PENTEST_MCP_ENGAGEMENT", None)

import config as configmod
from config import load_config, set_config
import session as sessionmod
import htb_api
from tools import recon, dns

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class isolate_store:
    """Point the session store at a throwaway dir so tests never touch real engagements."""
    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="sess-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        return Path(self.tmp)

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


# =========================================================================

def test_server_starts_without_htb_token():
    print("\n[1] MCP server starts without HTB_TOKEN")
    env = {k: v for k, v in os.environ.items() if k != "HTB_TOKEN"}
    env["HTB_TOKEN"] = ""  # even explicitly empty must be fine
    r = subprocess.run([sys.executable, "-c", "import server; print('started')"],
                       capture_output=True, text=True, cwd=str(REPO), env=env, timeout=60)
    check("import server succeeds with no token", r.returncode == 0 and "started" in r.stdout,
          f"rc={r.returncode} err={r.stderr[-200:]}")


def test_ctf_session_ip_only():
    print("\n[2] CTF session from engagement name + IP only")
    set_config(load_config(mode="ctf"))
    with isolate_store():
        r = sessionmod.session_start("HTB-Target", "10.10.10.3")
        check("session started", r["status"] in ("started", "resumed"), r.get("status"))
        check("scope defaulted to host /32", r["scope"] == ["10.10.10.3/32"], str(r.get("scope")))
        check("mode is ctf", r["mode"] == "ctf")
        check("live config scope updated", configmod.get_config().scope == ["10.10.10.3/32"])


def test_local_nmap_without_htb():
    print("\n[3] Local nmap executes without HTB connectivity")
    set_config(load_config(mode="ctf", scope=["127.0.0.1", "localhost"]))  # v1.0.1: CTF scope is enforced
    r = asyncio.run(recon.scan_quick("127.0.0.1"))
    check("scan_quick ran locally", r["status"] == "ran", r.get("status"))
    check("used a local binary", r.get("tool_used") in ("nmap", "rustscan", "masscan"))


def test_dns_without_htb():
    print("\n[4] DNS enumeration works without HTB connectivity")
    set_config(load_config(mode="ctf", scope=["127.0.0.1", "localhost"]))  # v1.0.1: CTF scope is enforced
    r = asyncio.run(dns.dns_resolve(["localhost"]))
    check("dns_resolve ran locally", r["status"] == "ran", r.get("status"))
    check("localhost resolved", any("127.0.0.1" in rec["resolved_ips"] for rec in r["hosts"]))


def test_findings_saved_locally():
    print("\n[5] Findings / evidence saved to local store")
    set_config(load_config(mode="ctf"))
    with isolate_store() as d:
        sessionmod.session_start("evidence-test", "10.10.10.9")
        sessionmod.session_note("finding", "open port 80 http", {"port": 80})
        sessionmod.session_note("flag", "HTB{local_evidence}", {})
        state_file = d / "evidence-test" / "state.json"
        check("state.json written locally", state_file.exists())
        state = json.loads(state_file.read_text())
        check("finding persisted", any("open port 80" in f["text"] for f in state["findings"]))
        check("flag persisted", state["flags"][0]["text"] == "HTB{local_evidence}")
        journal = d / "evidence-test" / "journal.ndjson"
        check("journal written locally", journal.exists() and journal.read_text().strip() != "")


def test_all_tools_without_htb_creds():
    print("[6] Existing tools work with no HTB credentials present")
    check("HTB_TOKEN absent from env", not os.environ.get("HTB_TOKEN"))
    set_config(load_config(mode="ctf", scope=["127.0.0.1", "localhost"]))  # v1.0.1: CTF scope is enforced
    scan = asyncio.run(recon.scan_quick("127.0.0.1"))
    look = asyncio.run(dns.dns_lookup("localhost", types=["A"]))
    check("scanner ran", scan["status"] == "ran")
    check("dns tool ran", look["status"] == "ran", look.get("status"))


def test_htb_tools_graceful_without_creds():
    print("\n[7] HTB-specific tools fail gracefully without credentials")
    os.environ.pop("HTB_TOKEN", None)
    raised = False
    try:
        htb_api.HTBClient()
    except htb_api.HTBAuthError:
        raised = True
    check("HTBClient raises clear auth error", raised)
    # server's lazy wrapper converts that into a clean status instead of crashing
    import server
    res = server._htb_client()
    check("server._htb_client returns auth_error status",
          isinstance(res, dict) and res.get("status") == "auth_error", str(res)[:80])


def test_bugbounty_requires_explicit_scope():
    print("\n[bonus] Bugbounty target init requires explicit scope (fail-closed)")
    set_config(load_config(mode="bugbounty"))  # empty scope
    with isolate_store():
        r = sessionmod.session_start("bb-test", "203.0.113.5")
        check("no-scope bugbounty init errors", r["status"] == "error", r.get("status"))
        r2 = sessionmod.session_start("bb-test", "203.0.113.5", scope=["203.0.113.0/24"])
        check("explicit-scope bugbounty init starts", r2["status"] in ("started", "resumed"))
        check("scope enforced in config", configmod.get_config().in_scope("203.0.113.5"))
        check("discovered asset not auto-authorized", not configmod.get_config().in_scope("8.8.8.8"))


def main():
    print("=" * 70)
    print("Local-first architecture test suite (HTB_TOKEN scrubbed)")
    print("=" * 70)
    for t in [test_server_starts_without_htb_token, test_ctf_session_ip_only,
              test_local_nmap_without_htb, test_dns_without_htb,
              test_findings_saved_locally, test_all_tools_without_htb_creds,
              test_htb_tools_graceful_without_creds,
              test_bugbounty_requires_explicit_scope]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
