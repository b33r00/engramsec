#!/usr/bin/env python3
"""Step 7 remediation — evidence payload / record-metadata field collisions (no pytest).

Regression for the defect found by benchmarks/harness/context_bench.py: the
web_dir_scan `web_results` payload carried "tool" and the screenshot `proxy_log`
payload carried "target". Both overwrote record metadata, so the content-address
verifier reported genuine evidence as "modified": false tamper alarms,
artifact_read refusals, and a scan cache that invalidated its own entries.
"""
from __future__ import annotations

import ast
import asyncio
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import artifact_index  # noqa: E402
import artifacts  # noqa: E402
import evidence  # noqa: E402
import evidence_integrity as ei  # noqa: E402
import metrics  # noqa: E402
import session as sessionmod  # noqa: E402
from config import load_config, set_config  # noqa: E402
from tests import web_lab  # noqa: E402
from tools import web, web_surface as ws  # noqa: E402

PASS, FAIL, SKIP = [], [], []
LAB = web_lab.start()
WORDLIST = str(REPO / "wordlists" / "web-small.txt")


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


class engagement:
    def __init__(self, name="fc", mode="ctf", scope=None):
        self.name, self.mode, self.scope = name, mode, scope

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="fc-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        sessionmod.session_start(self.name, "127.0.0.1", scope=self.scope)
        LAB.clear()
        return Path(self.tmp) / self.name

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def all_evidence_ids(eng: Path) -> list[str]:
    return sorted(p.stem for p in (eng / "raw").glob("ev-*.json") if not p.name.endswith(".raw.json")
                  and "tampered" not in p.parts)


# ====================================================================== guard


def test_reserved_key_guard():
    print("\n[store_evidence: reserved payload keys never clobber record metadata]")
    check("verifier and guard share one reserved-key list",
          tuple(artifact_index._EV_META) == tuple(evidence.RESERVED_RECORD_KEYS))
    with engagement():
        rec = evidence.store_evidence("web_results", "web_dir_scan", "http://127.0.0.1/",
                                      {"tool": "ffuf", "target": "http://elsewhere/", "discoveries": []})
        eid = rec["evidence_id"]
        stored = evidence.load_evidence(eid)
        check("record tool/target keep producer metadata",
              stored["tool"] == "web_dir_scan" and stored["target"] == "http://127.0.0.1/", json.dumps(stored)[:200])
        check("colliding payload values preserved under payload_<key>",
              stored.get("payload_tool") == "ffuf" and stored.get("payload_target") == "http://elsewhere/")
        check("content address verifies", ei.check_evidence(eid)["status"] == "verified",
              json.dumps(ei.check_evidence(eid)))
        again = evidence.store_evidence("web_results", "web_dir_scan", "http://127.0.0.1/",
                                        {"tool": "ffuf", "target": "http://elsewhere/", "discoveries": []})
        check("identical payload dedups to the same id (no false 'tampered' preservation)",
              again["evidence_id"] == eid and not (sessionmod.SESSIONS_DIR / "fc" / "raw" / "tampered").exists())
        plain = evidence.store_evidence("command", "m", "t", {"command": ["x"], "stdout": "y"})
        check("non-colliding payloads unchanged (ids stable)", "payload_tool" not in plain
              and evidence._safe_payload({"a": 1}) == {"a": 1})


def test_static_audit():
    print("\n[static audit: no production payload literal uses a reserved key]")
    reserved = set(evidence.RESERVED_RECORD_KEYS)
    offenders = []
    files = [p for p in REPO.glob("*.py")] + list((REPO / "tools").rglob("*.py"))
    for f in files:
        try:
            tree = ast.parse(f.read_text())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if fn not in ("store_evidence", "store_json"):
                continue
            payload = node.args[3] if len(node.args) > 3 else None
            if isinstance(payload, ast.Dict):
                keys = {k.value for k in payload.keys if isinstance(k, ast.Constant)}
                bad = keys & reserved
                if bad:
                    offenders.append(f"{f.relative_to(REPO)}:{node.lineno} {sorted(bad)}")
    check("no reserved keys in payload literals", not offenders, "; ".join(offenders))


# ====================================================================== web_dir_scan


def test_web_dir_scan_roundtrip():
    print("\n[web_dir_scan: integrity, artifact_read, cache hit — real lab + ffuf]")
    if not web._pick_dir_tool("ffuf")[0]:
        skip("web_dir_scan roundtrip", "ffuf not installed")
        return
    with engagement() as eng:
        r1 = run(web.web_dir_scan(LAB.base, wordlist=WORDLIST, extensions="zip,bak", tool="ffuf"))
        check("first scan ran", r1.get("status") == "ran", str(r1.get("status")))
        ids = all_evidence_ids(eng)
        statuses = {i: ei.check_evidence(i)["status"] for i in ids}
        check("every new evidence passes integrity check", ids and all(s == "verified" for s in statuses.values()),
              json.dumps(statuses))
        v = ei.evidence_verify(full=True)
        check("evidence_verify(full) reports integrity ok", v.get("integrity") == "ok"
              and v["counts"]["modified"] == 0, json.dumps(v.get("counts")))
        norm = [i for i in ids if evidence.load_evidence(i).get("kind") == "web_results"]
        check("normalized web_results evidence stored", len(norm) == 1)
        rec = evidence.load_evidence(norm[0])
        check("record tool = producing tool; engine kept as payload field",
              rec["tool"] == "web_dir_scan" and rec.get("engine") == "ffuf" and "payload_tool" not in rec)
        try:
            rd = artifacts.artifact_read(norm[0], grep="backup")
            ok = rd.get("status") == "ok"
        except Exception as ex:  # noqa: BLE001
            ok, rd = False, {"error": str(ex)[:200]}
        check("artifact_read returns the normalized results", ok, json.dumps(rd, default=str)[:200])
        n = len(LAB.log)
        r2 = run(web.web_dir_scan(LAB.base, wordlist=WORDLIST, extensions="zip,bak", tool="ffuf"))
        check("identical repeat is a cache hit", bool(r2.get("cached")), str({k: r2.get(k) for k in ("status", "cached")}))
        check("cache hit sent no requests to the target", len(LAB.log) == n, f"{len(LAB.log) - n} requests")
        s = metrics.metrics_summary()
        check("duplicate scan avoided is metered", s["efficiency"]["duplicate_scans_avoided"] >= 1)
        check("no evidence moved to raw/tampered", not (eng / "raw" / "tampered").exists())


# ====================================================================== screenshot


def test_screenshot_proxy_log():
    print("\n[screenshot: proxy_log evidence is not falsely 'tampered']")
    engines, _ = ws._screenshot_engines()
    if not engines:
        skip("screenshot proxy_log", "no headless browser")
        return
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]) as eng:
        r = run(ws.screenshot_capture(LAB.base + "/"))
        px = r.get("scope_proxy") or {}
        eid = px.get("log_evidence_id")
        if not eid:
            skip("screenshot proxy_log", f"no proxy log produced: {str(r.get('attempts'))[:160]}")
            return
        rec = evidence.load_evidence(eid)
        check("proxy_log record keeps producer target; final URL under final_url",
              rec["kind"] == "proxy_log" and rec.get("final_url") and "payload_target" not in rec
              and rec["target"] == rec["final_url"], json.dumps({k: rec.get(k) for k in ("target", "final_url")}))
        check("proxy_log evidence verifies", ei.check_evidence(eid)["status"] == "verified",
              json.dumps(ei.check_evidence(eid)))
        ids = all_evidence_ids(eng)
        bad = {i: s for i in ids if (s := ei.check_evidence(i)["status"]) not in ("verified",)}
        check("all screenshot evidence verifies (image sidecars included)", not bad, json.dumps(bad))
        v = ei.evidence_verify(full=True)
        check("evidence_verify(full) ok after screenshot", v.get("integrity") == "ok", json.dumps(v.get("counts")))
        try:
            artifacts.artifact_read(eid, limit=500)
            ok = True
        except Exception:  # noqa: BLE001
            ok = False
        check("artifact_read serves the proxy log", ok)


def main() -> int:
    try:
        for t in (test_reserved_key_guard, test_static_audit, test_web_dir_scan_roundtrip, test_screenshot_proxy_log):
            t()
    finally:
        web_lab.stop()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed, {len(SKIP)} skipped")
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
