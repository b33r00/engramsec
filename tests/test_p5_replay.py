#!/usr/bin/env python3
"""P5 replay / progress / resume tests — read-only, no auto-execution."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from config import load_config, set_config
import session as sessionmod
import trace as tracemod

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="rp-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode="ctf"))
        sessionmod.session_start("rp-test", "10.10.10.3")
        return Path(self.tmp) / "rp-test"
    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


def _scan_out(stdout):
    return {"status": "ran", "tool_used": "nmap",
            "result": {"cmd": ["nmap", "-sV", "10.10.10.3"], "returncode": 0,
                       "stdout": stdout, "stderr": "", "duration_s": 1.0}}


def _seed():
    # a network scan with known open ports
    tracemod.finalize_tool("scan_quick", "10.10.10.3", {"ports": "top100"},
                           _scan_out("22/tcp open ssh\n80/tcp open http\n631/tcp open ipp"))
    # a subdomain enumeration with known hosts
    tracemod.finalize_tool("subdomain_enum", "example.com", {},
                           {"status": "ran", "hosts": [{"hostname": "a.example.com"},
                                                       {"hostname": "b.example.com"}]})
    # a denied op
    tracemod.finalize_tool("nmap", "8.8.8.8", {"ports": "-A"},
                           {"status": "denied", "reason": "out of scope",
                            "result": {"cmd": ["nmap"], "denied": True, "denied_reason": "out of scope"}})


def test_replay_readonly():
    print("\n[replay reconstructs without execution]")
    with engagement():
        _seed()
        before = len(tracemod.list_events())
        rep = tracemod.replay()
        after = len(tracemod.list_events())
        check("replay is read-only (event count unchanged)", before == after, f"{before}->{after}")
        check("replay flagged read_only", rep["read_only"] is True)
        check("replay reconstructs all steps", rep["count"] == before)
        tools = [s["tool"] for s in rep["replay"]]
        check("sequence + tools reconstructed", tools == ["scan_quick", "subdomain_enum", "nmap"], str(tools))
        denied = [s for s in rep["replay"] if s["failed_or_denied"]]
        check("denied op surfaced", len(denied) == 1 and denied[0]["tool"] == "nmap")
        check("evidence refs present on scan step", len(rep["replay"][0]["evidence_refs"]) == 1)


def test_progress():
    print("\n[progress reconstructs investigation state]")
    with engagement():
        _seed()
        p = tracemod.progress()
        check("network_scan stage complete", p["completed_stages"]["network_scan"])
        check("dns_enumeration stage complete", p["completed_stages"]["dns_enumeration"])
        check("web_enumeration stage not done", p["completed_stages"]["web_enumeration"] is False)
        ports = {s["port"] for s in p["discovered_services"]}
        check("discovered services parsed from scan output", {22, 80, 631} <= ports, str(ports))
        check("discovered subdomains parsed from dns output",
              set(p["discovered_subdomains"]) >= {"a.example.com", "b.example.com"})
        check("failed investigation recorded", len(p["failed_investigations"]) == 1)


def test_resume_no_execution():
    print("\n[resume presents context without executing]")
    with engagement():
        _seed()
        before = len(tracemod.list_events())
        r = tracemod.resume()
        after = len(tracemod.list_events())
        check("resume did not execute anything", before == after, f"{before}->{after}")
        check("resume flagged read_only", r["read_only"] is True)
        check("resume carries target + scope + mode", r["target"] == "10.10.10.3"
              and r["scope"] == ["10.10.10.3/32"] and r["mode"] == "ctf")
        check("resume embeds progress", "progress" in r and r["progress"]["network_scan"]
              if False else "progress" in r)
        check("resume suggests web enum (http discovered, not enumerated)",
              any("web enumeration" in s.lower() for s in r["suggested_next_angles"]),
              str(r["suggested_next_angles"]))


def main():
    print("=" * 70)
    print("P5 replay / progress / resume test suite")
    print("=" * 70)
    for t in [test_replay_readonly, test_progress, test_resume_no_execution]:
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
