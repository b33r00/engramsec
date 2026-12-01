#!/usr/bin/env python3
"""P4 evidence/findings core tests (self-contained; no pytest)."""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import os
os.environ["HTB_TOKEN"] = "SECRET-TOKEN-ABC123"  # to prove capsule sanitization

import config as configmod
from config import load_config, set_config
import session as sessionmod
import evidence

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, mode="ctf", scope=None, target="10.10.10.3"):
        self.mode, self.scope, self.target = mode, scope, target
    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="ev-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope))
        sessionmod.session_start("ev-test", self.target, scope=self.scope)
        return Path(self.tmp) / "ev-test"
    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


def _cmd_finding(**kw):
    ev = evidence.store_evidence("command", "nmap", "10.10.10.3",
                                 {"command": ["printf", "PORT80 MARKER123"],
                                  "returncode": 0, "stdout": "PORT80 MARKER123", "stderr": ""})
    return ev, evidence.add_finding("open port 80", "10.10.10.3", tool="nmap",
                                    evidence_ids=[ev["evidence_id"]], verify_marker="MARKER123", **kw)


def test_three_independent_fields():
    print("\n[three independent fields + buckets]")
    with engagement() as d:
        _, f = _cmd_finding(severity="high", lead_priority="low", verification_status="candidate")
        check("fields stored independently",
              f["severity"] == "high" and f["lead_priority"] == "low"
              and f["verification_status"] == "candidate")
        check("bucket reflects PRIORITY not severity (low/, not high/)",
              (d / "low" / f"{f['finding_id']}.json").exists()
              and not (d / "high" / f"{f['finding_id']}.json").exists())
        # change severity only -> priority & verification unchanged
        f2 = evidence.update_finding(f["finding_id"], severity="critical")
        check("severity change leaves priority/verification intact",
              f2["severity"] == "critical" and f2["lead_priority"] == "low"
              and f2["verification_status"] == "candidate")


def test_stable_id_and_dedup():
    print("\n[stable id + dedup]")
    with engagement():
        ev = evidence.store_evidence("command", "nmap", "10.10.10.3",
                                     {"command": ["x"], "stdout": "a"})
        f1 = evidence.add_finding("dup", "10.10.10.3", tool="nmap", evidence_ids=[ev["evidence_id"]])
        f2 = evidence.add_finding("dup", "10.10.10.3", tool="nmap")  # same dedup_key
        check("same dedup key -> same stable id", f1["finding_id"] == f2["finding_id"])
        check("no duplicate finding files",
              len(evidence.list_findings()) == 1, str(len(evidence.list_findings())))


def test_immutable_raw_and_history():
    print("\n[immutable raw + classification history]")
    with engagement() as d:
        ev, f = _cmd_finding(severity="low", lead_priority="medium")
        raw_path = d / "raw" / f"{ev['evidence_id']}.json"
        before = raw_path.read_bytes()
        # reclassify across all three fields
        evidence.update_finding(f["finding_id"], lead_priority="high")
        evidence.update_finding(f["finding_id"], severity="critical")
        evidence.update_finding(f["finding_id"], verification_status="verified")
        after = raw_path.read_bytes()
        check("raw evidence byte-identical after reclassification", before == after)
        rec = evidence.get_finding(f["finding_id"])
        changes = [h for h in rec["classification_history"] if h.get("field") in
                   ("lead_priority", "severity", "verification_status") and "from" in h]
        check("history recorded each field change (3)", len(changes) == 3, str(len(changes)))
        check("bucket moved to high/", (d / "high" / f"{f['finding_id']}.json").exists()
              and not (d / "medium" / f"{f['finding_id']}.json").exists())
        # re-storing identical evidence yields same id, no overwrite
        ev2 = evidence.store_evidence("command", "nmap", "10.10.10.3",
                                      {"command": ["printf", "PORT80 MARKER123"],
                                       "returncode": 0, "stdout": "PORT80 MARKER123", "stderr": ""})
        check("identical evidence content-addressed to same id", ev2["evidence_id"] == ev["evidence_id"])


def test_capsule_sanitization():
    print("\n[proof capsule + sanitization]")
    with engagement() as d:
        ev = evidence.store_evidence("command", "curl", "10.10.10.3",
                                     {"command": ["curl", "-H", "Authorization: Bearer SECRET-TOKEN-ABC123",
                                                  "http://10.10.10.3/"],
                                      "returncode": 0, "stdout": "token=SECRET-TOKEN-ABC123 ok", "stderr": ""})
        f = evidence.add_finding("auth probe", "10.10.10.3", tool="curl",
                                 evidence_ids=[ev["evidence_id"]])
        cap = evidence.make_capsule(f["finding_id"], verify_marker="ok")
        blob = json.dumps(cap)
        check("capsule has reproducible command", cap["reproducible_command"] is not None)
        check("HTB_TOKEN value not leaked into capsule", "SECRET-TOKEN-ABC123" not in blob)
        check("execution metadata present", cap["execution_metadata"]["mode"] == "ctf")
        check("raw evidence still contains unredacted value (local only)",
              "SECRET-TOKEN-ABC123" in (d / "raw" / f"{ev['evidence_id']}.json").read_text())


def test_verify_enum_safe():
    print("\n[enumeration-safe verification]")
    with engagement():
        _, f = _cmd_finding(severity="high", lead_priority="high")
        r = asyncio.run(evidence.verify_finding(f["finding_id"]))
        check("re-run verified via marker", r["verified"] is True and r["verification_status"] == "verified",
              str(r))
        rec = evidence.get_finding(f["finding_id"])
        check("verification status persisted", rec["verification_status"] == "verified")
        check("verification added new evidence (immutably)", len(rec["evidence_ids"]) >= 2)
    with engagement():
        ev = evidence.store_evidence("command", "sqlmap", "10.10.10.3",
                                     {"command": ["sqlmap", "-u", "http://10.10.10.3/?id=1", "--batch"],
                                      "returncode": 0, "stdout": "injectable", "stderr": ""})
        f = evidence.add_finding("sqli?", "10.10.10.3", tool="sqlmap", evidence_ids=[ev["evidence_id"]])
        r = asyncio.run(evidence.verify_finding(f["finding_id"]))
        check("intrusive command refused (no exploit re-run)", r["status"] == "refused", str(r))


def test_verify_scope_denied():
    print("\n[verification respects scope in bugbounty]")
    with engagement(mode="bugbounty", scope=["10.10.10.0/24"], target="10.10.10.3"):
        ev = evidence.store_evidence("command", "nmap", "8.8.8.8",
                                     {"command": ["nmap", "-F", "8.8.8.8"], "returncode": 0,
                                      "stdout": "x", "stderr": ""})
        f = evidence.add_finding("oos", "8.8.8.8", tool="nmap", evidence_ids=[ev["evidence_id"]])
        r = asyncio.run(evidence.verify_finding(f["finding_id"]))
        check("out-of-scope verify denied", r["status"] == "denied", str(r))


def test_observe_attach():
    print("\n[observe + attach from tool result]")
    with engagement():
        tool_result = {"status": "ran", "tool_used": "nmap",
                       "result": {"cmd": ["nmap", "-F", "10.10.10.3"], "returncode": 0,
                                  "stdout": "22/tcp open ssh", "stderr": ""}}
        obs = evidence.observe("nmap", "10.10.10.3", tool_result)
        check("observe creates candidate", obs["verification_status"] == "candidate")
        check("observe attached evidence", len(obs["evidence_ids"]) == 1)
        tool_result2 = {"result": {"cmd": ["nmap", "-sV", "10.10.10.3"], "returncode": 0,
                                   "stdout": "22/tcp open ssh OpenSSH 8.2", "stderr": ""}}
        att = evidence.attach(obs["finding_id"], "nmap", "10.10.10.3", tool_result2)
        check("attach adds evidence to same finding", len(att["evidence_ids"]) == 2)


def main():
    print("=" * 70)
    print("P4 evidence/findings core test suite")
    print("=" * 70)
    for t in [test_three_independent_fields, test_stable_id_and_dedup,
              test_immutable_raw_and_history, test_capsule_sanitization,
              test_verify_enum_safe, test_verify_scope_denied, test_observe_attach]:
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
