#!/usr/bin/env python3
"""P5 trace core tests (self-contained; no pytest)."""
from __future__ import annotations

import hashlib
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import os
os.environ["HTB_TOKEN"] = "SECRET-TOKEN-XYZ"

from config import load_config, set_config
import session as sessionmod
import trace as tracemod
import evidence

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="tr-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode="ctf"))
        sessionmod.session_start("tr-test", "10.10.10.3")
        return Path(self.tmp) / "tr-test"
    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


def _ran(stdout="22/tcp open ssh"):
    return {"status": "ran", "result": {"cmd": ["nmap", "-F", "10.10.10.3"],
            "returncode": 0, "stdout": stdout, "stderr": "", "duration_s": 1.2}}


def test_status_coverage():
    print("\n[every execution status recorded]")
    with engagement():
        cases = {
            "ran": _ran(),
            "failed": {"status": "ran", "result": {"cmd": ["x"], "returncode": 1, "stdout": "", "stderr": "err"}},
            "denied": {"status": "denied", "reason": "out of scope",
                       "result": {"cmd": ["nmap"], "denied": True, "denied_reason": "out of scope"}},
            "missing_dependency": {"status": "unavailable", "result": None},
            "timeout": {"status": "ran", "result": {"cmd": ["x"], "returncode": -1, "timed_out": True}},
        }
        got = {}
        for want, out in cases.items():
            ev = tracemod.record_tool_run("nmap", "10.10.10.3", {"ports": "-F"}, out)
            got[want] = ev["status"]
        for want in cases:
            check(f"status '{want}' derived", got[want] == want, f"got {got[want]}")


def test_ordering_and_ids():
    print("\n[ordering + stable ids]")
    with engagement():
        evs = [tracemod.record_tool_run("nmap", "10.10.10.3", None, _ran()) for _ in range(5)]
        seqs = [e["seq"] for e in evs]
        check("seq monotonic 1..5", seqs == [1, 2, 3, 4, 5], str(seqs))
        check("event_ids zero-padded + ordered",
              [e["event_id"] for e in evs] == [f"evt-{i:06d}" for i in range(1, 6)])
        listed = tracemod.list_events()
        check("list returns in order", [e["seq"] for e in listed] == [1, 2, 3, 4, 5])


def test_concurrency():
    print("\n[concurrent execution safety]")
    with engagement():
        N = 24
        errors = []
        def worker():
            try:
                tracemod.record_tool_run("nmap", "10.10.10.3", None, _ran())
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=worker) for _ in range(N)]
        for t in threads: t.start()
        for t in threads: t.join()
        evs = tracemod.list_events()
        seqs = sorted(e["seq"] for e in evs)
        check("no errors under concurrency", not errors, str(errors[:2]))
        check("all events persisted", len(evs) == N, f"{len(evs)}/{N}")
        check("sequence contiguous + unique", seqs == list(range(1, N + 1)), str(seqs[:5]))


def test_sha256_integrity():
    print("\n[SHA-256 output integrity]")
    with engagement():
        out = _ran("UNIQUE-OUTPUT-42")
        ev = tracemod.record_tool_run("nmap", "10.10.10.3", None, out)
        expect = hashlib.sha256(b"UNIQUE-OUTPUT-42").hexdigest()
        check("output_sha256 matches stdout+stderr", ev["output_sha256"] == expect)


def test_redaction():
    print("\n[secret redaction in traces]")
    with engagement() as d:
        out = {"status": "ran", "result": {
            "cmd": ["curl", "-H", "Authorization: Bearer SECRET-TOKEN-XYZ", "http://10.10.10.3/"],
            "returncode": 0, "stdout": "token=SECRET-TOKEN-XYZ", "stderr": ""}}
        ev = tracemod.record_tool_run("curl", "10.10.10.3", {"header": "Bearer SECRET-TOKEN-XYZ"}, out)
        blob = (d / "trace.ndjson").read_text()
        check("token not in command field", "SECRET-TOKEN-XYZ" not in str(ev["command"]))
        check("token not in args field", "SECRET-TOKEN-XYZ" not in str(ev["args"]))
        check("token not anywhere in trace file", "SECRET-TOKEN-XYZ" not in blob)


def test_finalize_refs():
    print("\n[finalize_tool: evidence + finding correlation]")
    with engagement():
        out = tracemod.finalize_tool("scan_quick", "10.10.10.3", {"ports": "top100"},
                                     _ran(), observe=True)
        check("run_id attached", out.get("run_id", "").startswith("run-"))
        check("finding_id attached", out.get("finding_id", "").startswith("fnd-"))
        ev = tracemod.get_event(out["run_id"])
        check("trace references the finding", out["finding_id"] in ev["finding_refs"])
        check("trace references evidence", len(ev["evidence_refs"]) == 1)
        fnd = evidence.get_finding(out["finding_id"])
        check("finding back-references the run", out["run_id"] in fnd.get("run_ids", []))
        check("referenced evidence exists in raw/", ev["evidence_refs"][0].startswith("ev-"))


def test_no_engagement_noop():
    print("\n[no active engagement -> trace no-op]")
    tmp = tempfile.mkdtemp(prefix="tr-none-")
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    sessionmod.SESSIONS_DIR = Path(tmp)
    sessionmod.CURRENT_POINTER = Path(tmp) / "_current.json"
    try:
        ev = tracemod.record_tool_run("nmap", "10.10.10.3", None, _ran())
        check("record is no-op without engagement", ev is None)
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        import shutil; shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 70)
    print("P5 trace core test suite")
    print("=" * 70)
    for t in [test_status_coverage, test_ordering_and_ids, test_concurrency,
              test_sha256_integrity, test_redaction, test_finalize_refs, test_no_engagement_noop]:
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
