#!/usr/bin/env python3
"""V2 Phases 5–6 — Burp REST bridge and HackerOne/Bugcrowd read-only integration (no pytest).

All HTTP is served by httpx.MockTransport (no Burp, no platform, no network).
Covers: loopback-only Burp endpoint, API key redaction, issue import as
candidates with sanitized request/response evidence, out-of-scope issues never
imported, gated scan launch with Burp-side scope limited to authorized URLs,
scope restrictions honoured, read-only (GET-only) platform import producing an
inactive candidate scope file that validates, unsupported asset types listed,
the engagement scope untouched, and verified-only, never-submitted report drafts.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import httpx  # noqa: E402

import burp_bridge as bb  # noqa: E402
import evidence  # noqa: E402
import platforms  # noqa: E402
import scope as scopemod  # noqa: E402
import session as sessionmod  # noqa: E402
import trace as tracemod  # noqa: E402
from config import get_config, load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []
KEY = "burpkey-ABCDEF0123456789secret"
TOKEN = "h1token-ZZZZ9876543210secret"
BEARER = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class eng:
    def __init__(self, mode="ctf", target="127.0.0.1", scope=None, scope_file=None):
        self.mode, self.target, self.scope, self.scope_file = mode, target, scope, scope_file

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2int-"))
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = self.tmp / "sessions"
        sessionmod.SESSIONS_DIR.mkdir()
        sessionmod.CURRENT_POINTER = sessionmod.SESSIONS_DIR / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=str(self.tmp / "out")))
        kw = {"scope": self.scope} if self.scope else {}
        if self.scope_file:
            kw["scope_file"] = self.scope_file
        self.start = sessionmod.session_start("int", self.target, **kw)
        self._env = {k: os.environ.get(k) for k in ("PENTEST_MCP_BURP_URL", "PENTEST_MCP_BURP_API_KEY",
                                                     "PENTEST_MCP_H1_USERNAME", "PENTEST_MCP_H1_TOKEN",
                                                     "PENTEST_MCP_BURP_DROP")}
        for k in self._env:
            os.environ.pop(k, None)
        return self

    def __exit__(self, *exc):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        bb._TRANSPORT = None
        platforms._TRANSPORT = None
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def issue(origin, path, name, sev="high"):
    req = (f"GET {path}?session=abc&q=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {BEARER}\r\n"
           f"Cookie: sid=s3cr3tcookie\r\nContent-Type: application/json\r\n\r\n{{\"password\": \"hunter2\"}}")
    resp = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=newsecret\r\n\r\n<html>ok</html>"
    return {"type": "issue_found", "issue": {
        "name": name, "type_index": 5245344, "serial_number": "1", "severity": sev, "confidence": "firm",
        "origin": origin, "path": path, "description": f"found with token {BEARER}",
        "evidence": [{"type": "InformationListEvidence", "request_response": {
            "request": [{"type": "DataSegment", "data": b64(req)}],
            "response": [{"type": "DataSegment", "data": b64(resp)}]}}]}}


class BurpMock:
    def __init__(self):
        self.calls = []

    def __call__(self, req: httpx.Request):
        self.calls.append((req.method, str(req.url), req.content.decode() if req.content else ""))
        p = req.url.path
        if p.endswith("/v0.1/") or p.endswith("/v0.1"):
            return httpx.Response(200, text="<html>Burp REST API</html>", headers={"server": "Burp"})
        if p.endswith("/knowledge_base/issue_definitions"):
            return httpx.Response(200, json=[{"issue_type_id": "5245344", "name": "Cross-origin resource sharing",
                                              "typical_severity": "info"}, {"issue_type_id": "1", "name": "SQL injection",
                                                                            "typical_severity": "high"}])
        if p.endswith("/scan/7"):
            return httpx.Response(200, json={"scan_status": "succeeded", "scan_metrics": {"crawl_requests_made": 3},
                                             "issue_events": [issue("http://127.0.0.1:9", "/api/user", "CORS issue"),
                                                              issue("https://evil.notinscope.test", "/x", "Other")]})
        if p.endswith("/scan") and req.method == "POST":
            return httpx.Response(201, headers={"location": "42"})
        return httpx.Response(404)


def test_burp():
    print("\n[1 Burp bridge]")
    with eng() as E:
        os.environ["PENTEST_MCP_BURP_URL"] = "http://burp.example.com:1337"
        check("non-loopback Burp URL refused", bb.health()["status"] == "error")
        os.environ["PENTEST_MCP_BURP_URL"] = "http://127.0.0.1:1337"
        os.environ["PENTEST_MCP_BURP_API_KEY"] = KEY
        bb._TRANSPORT = httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")))
        h = bb.health()
        check("Burp down -> unreachable with hint", h["status"] == "unreachable" and "REST API" in h["hint"])
        m = BurpMock()
        bb._TRANSPORT = httpx.MockTransport(m)
        h = bb.health()
        check("health ok", h["status"] == "ok" and h["auth"] == "api_key")
        check("API key used in path but never returned", KEY in m.calls[-1][1] and KEY not in json.dumps(h))
        d = bb.issue_definitions(query="sql")
        check("issue definitions filtered", d["count"] == 1 and d["definitions"][0]["name"] == "SQL injection")
        s = bb.scan_status("7")
        check("scan status", s["scan_status"] == "succeeded" and s["issues"] == 2)
        r = bb.import_issues("7")
        check("in-scope issue imported", r["imported"] == 1, str(r)[:300])
        check("out-of-scope issue skipped, not authorized", r["skipped_count"] == 1
              and not get_config().scope_check("evil.notinscope.test").allowed)
        fs = evidence.list_findings()
        check("imported issue is a CANDIDATE", len(fs) == 1 and fs[0]["verification_status"] == "candidate"
              and fs[0]["title"].startswith("[burp candidate]"), str([(f["title"], f["verification_status"]) for f in fs]))
        ev = evidence.load_evidence(r["issues"][0]["evidence_id"])
        blob = json.dumps(ev)
        check("request/response stored", "GET /api/user" in blob and "<html>ok</html>" in blob)
        check("Authorization/Cookie/Set-Cookie masked", BEARER not in blob and "s3cr3tcookie" not in blob
              and "newsecret" not in blob, blob[:400])
        check("sensitive body/query values redacted", "hunter2" not in blob and "session=abc" not in blob)
        trace_txt = (sessionmod.engagement_dir(None) / "trace.ndjson").read_text()
        check("API key absent from trace", KEY not in trace_txt)
        check("import traced", any(e.get("tool") == "burp_bridge" for e in tracemod.list_events()))
        b0 = r["issues"][0]["burp"]
        check("original Burp identifiers preserved", b0 == {"task_id": "7", "serial_number": "1", "type_index": 5245344}
              and ev["data"]["issue"]["serial_number"] == "1" if isinstance(ev.get("data"), dict) else
              b0["serial_number"] == "1", str(b0))
        r_again = bb.import_issues("7")
        fs2 = evidence.list_findings()
        check("re-import deduplicates into the same candidate", len(fs2) == 1
              and r_again["issues"][0]["finding_id"] == r["issues"][0]["finding_id"], str(len(fs2)))
        eng_dir = sessionmod.engagement_dir(None)
        check("engagement association: evidence stored inside the active engagement",
              any(r["issues"][0]["evidence_id"] in f.name for f in eng_dir.rglob("*.json")))
        n = len(m.calls)
        r = asyncio.run(bb.scan_launch(["http://127.0.0.1:9/"]))
        check("scan launch needs approval", r["status"] == "approval_required" and len(m.calls) == n)
        r = asyncio.run(bb.scan_launch(["http://127.0.0.1:9/", "https://evil.notinscope.test/"], approve=True))
        check("approved launch ran with task id", r["status"] == "ran" and r["task_id"] == "42", str(r)[:300])
        body = json.loads(m.calls[-1][2])
        check("Burp-side scope = only authorized URLs", body["urls"] == ["http://127.0.0.1:9/"] and
              [x["rule"] for x in body["scope"]["include"]] == ["http://127.0.0.1:9/"], str(body))
        check("out-of-scope URL reported", len(r["denied"]) == 1)
        posts = len([c for c in m.calls if c[0] == "POST"])
        r = asyncio.run(bb.scan_launch(["https://evil.notinscope.test/"], approve=True))
        check("no authorized URL -> denied, no POST", r["status"] == "denied"
              and len([c for c in m.calls if c[0] == "POST"]) == posts == 1)


def test_burp_restrictions():
    print("\n[2 Burp respects scope restrictions (bug bounty)]")
    tmp = Path(tempfile.mkdtemp(prefix="v2scope-"))
    sf = tmp / "scope.yaml"
    sf.write_text("program: t\nin_scope:\n  - 127.0.0.1\n  - target: 127.0.0.2\n    restrictions:\n"
                  "      allow_state_change: false\n")
    try:
        with eng(mode="bugbounty", target="127.0.0.1", scope_file=str(sf)) as E:
            check("bug-bounty engagement started from scope file", E.start.get("status") == "started", str(E.start)[:200])
            os.environ["PENTEST_MCP_BURP_URL"] = "http://127.0.0.1:1337"
            m = BurpMock()
            bb._TRANSPORT = httpx.MockTransport(m)
            r = asyncio.run(bb.scan_launch(["http://127.0.0.1/"], approve=True))
            check("bug bounty: launch without a named (throttled) scan configuration refused",
                  r["status"] == "error" and "scan_configuration" in r["message"]
                  and not [c for c in m.calls if c[0] == "POST"])
            r = asyncio.run(bb.scan_launch(["http://127.0.0.1/"], scan_configuration="lab-throttled"))
            check("bug bounty: mode-specific approval gate", r["status"] == "approval_required"
                  and r["gate"] == "gate.active_scan_bugbounty")
            r = asyncio.run(bb.scan_launch(["http://127.0.0.2/"], approve=True, scan_configuration="lab-throttled"))
            check("allow_state_change:false target refused for active scan", r["status"] == "denied"
                  and "state-changing" in json.dumps(r["denied"]), str(r)[:300])
            check("nothing posted to Burp", not [c for c in m.calls if c[0] == "POST"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


H1_PAGE1 = {"data": [
    {"attributes": {"asset_identifier": "app.lab.test", "asset_type": "URL", "eligible_for_submission": True,
                    "instruction": "rate limit 5 rps"}},
    {"attributes": {"asset_identifier": "*.api.lab.test", "asset_type": "WILDCARD", "eligible_for_submission": True}},
    {"attributes": {"asset_identifier": "192.0.2.0/24", "asset_type": "CIDR", "eligible_for_submission": True}},
    {"attributes": {"asset_identifier": "github.com/lab/repo", "asset_type": "SOURCE_CODE"}},
], "links": {"next": "https://api.hackerone.com/v1/hackers/programs/lab/structured_scopes?page%5Bnumber%5D=2"}}
H1_PAGE2 = {"data": [
    {"attributes": {"asset_identifier": "admin.lab.test", "asset_type": "URL", "eligible_for_submission": False}},
    {"attributes": {"asset_identifier": "com.lab.app", "asset_type": "GOOGLE_PLAY_APP_ID"}},
    {"attributes": {"asset_identifier": "lab*.test", "asset_type": "WILDCARD", "eligible_for_submission": True}},
], "links": {}}


def test_platform_import():
    print("\n[3 HackerOne/Bugcrowd scope import (read-only, inactive candidate file)]")
    with eng(mode="bugbounty", target="app.example.test", scope=["app.example.test"]) as E:
        before = scopemod.scope_summary()
        r = platforms.scope_import("hackerone", "lab")
        check("missing credentials -> clear error", r["status"] == "error" and "credentials" in r["message"])
        os.environ["PENTEST_MCP_H1_USERNAME"] = "researcher"
        os.environ["PENTEST_MCP_H1_TOKEN"] = TOKEN
        seen = []

        def h1(req):
            seen.append((req.method, str(req.url)))
            if "page%5Bnumber%5D=2" in str(req.url):
                return httpx.Response(200, json=H1_PAGE2)
            return httpx.Response(200, json=H1_PAGE1)
        platforms._TRANSPORT = httpx.MockTransport(h1)
        out = E.tmp / "h1.yaml"
        r = platforms.scope_import("hackerone", "lab", out_path=str(out))
        check("import ok", r["status"] == "ok", str(r)[:300])
        check("read-only: GET requests only", seen and all(m == "GET" for m, _ in seen))
        check("pagination followed", len(seen) == 2)
        check("candidate file is NOT active", r["active"] is False)
        check("engagement scope unchanged", scopemod.scope_summary() == before and r["engagement_scope_unchanged"])
        doc = __import__("yaml").safe_load(out.read_text())
        check("in-scope assets mapped", doc["in_scope"] == ["app.lab.test", "*.api.lab.test", "192.0.2.0/24"],
              str(doc["in_scope"]))
        check("ineligible asset becomes exclusion", doc["out_of_scope"] == ["admin.lab.test"])
        ni = {x["identifier"]: x["reason"] for x in r["not_imported"]}
        check("non-network asset types listed, not guessed", {"github.com/lab/repo", "com.lab.app"} <= set(ni))
        check("inexpressible wildcard listed", "lab*.test" in ni)
        check("wildcard apex note", any("apex" in n["instruction"] for n in r["notes"]))
        check("review banner in file", out.read_text().startswith("# IMPORTED CANDIDATE SCOPE"))
        v = scopemod.scope_validate(str(out))
        check("generated file validates with scope_validate", v.get("valid") is True and v["in_scope_rules"] == 3
              and v["out_of_scope_rules"] == 1, json.dumps(v)[:300])
        check("not activated by validation", not get_config().scope_check("app.lab.test").allowed)
        r2 = platforms.scope_import("hackerone", "lab", out_path=str(out))
        check("existing file never overwritten", r2["status"] == "error")
        platforms._TRANSPORT = httpx.MockTransport(lambda req: httpx.Response(401, json={"errors": ["bad"]}))
        r3 = platforms.scope_import("hackerone", "lab", out_path=str(E.tmp / "x.yaml"))
        check("401 handled; token never echoed", r3["status"] == "error" and TOKEN not in json.dumps(r3))
        check("bad handle rejected", platforms.scope_import("hackerone", "../etc")["status"] == "error")
        bc = E.tmp / "bc.json"
        bc.write_text(json.dumps({"groups": [
            {"in_scope": True, "targets": [{"name": "shop.lab.test", "category": "website"},
                                           {"name": "Lab iOS", "category": "ios"}]},
            {"in_scope": False, "targets": [{"name": "legacy.lab.test", "category": "website"}]}]}))
        r4 = platforms.scope_import("bugcrowd", "lab", out_path=str(E.tmp / "bc.yaml"), from_file=str(bc))
        check("Bugcrowd offline import", r4["status"] == "ok" and r4["in_scope"] == 1 and r4["out_of_scope"] == 1,
              str(r4)[:300])
        # V2.1: provenance (source URL, retrieval time, raw snapshot + hash), rate limits, truncation
        import hashlib
        snap = Path(r["snapshot"]["path"])
        check("raw snapshot stored next to candidate; hash matches", snap.exists() and
              hashlib.sha256(snap.read_bytes()).hexdigest() == r["snapshot"]["sha256"]
              and r["snapshot"]["sha256"] in out.read_text())
        check("source URL + retrieval timestamp recorded", r["source"]["url"].startswith(platforms.H1_API)
              and r["source"]["retrieved_at"].endswith("Z") and "source_url=" in out.read_text())
        check("snapshot carries no credential", TOKEN not in snap.read_text())
        slept, n429 = [], {"n": 0}

        def limited(req):
            if n429["n"] < 2:
                n429["n"] += 1
                return httpx.Response(429, headers={"Retry-After": "2"})
            body = dict(H1_PAGE1)
            body["links"] = {}
            return httpx.Response(200, json=body)
        platforms._TRANSPORT = httpx.MockTransport(limited)
        orig_sleep, platforms._SLEEP = platforms._SLEEP, slept.append
        try:
            r5 = platforms.scope_import("hackerone", "lab", out_path=str(E.tmp / "rl.yaml"))
            check("429 + Retry-After honoured, then succeeds", r5["status"] == "ok" and slept == [2, 2]
                  and r5["source"]["rate_limited_retries"] == 2, str(r5)[:300])
            platforms._TRANSPORT = httpx.MockTransport(lambda req: httpx.Response(429, headers={"Retry-After": "3600"}))
            r6 = platforms.scope_import("hackerone", "lab", out_path=str(E.tmp / "rl2.yaml"))
            check("excessive Retry-After -> clean error, nothing written", r6["status"] == "error"
                  and "rate limit" in r6["message"] and not (E.tmp / "rl2.yaml").exists())
            calls = {"n": 0}

            def endless(req):
                calls["n"] += 1
                body = dict(H1_PAGE1)
                body["links"] = {"next": platforms.H1_API + f"/hackers/programs/lab/structured_scopes?p={calls['n']}"}
                return httpx.Response(200, json=body)
            platforms._TRANSPORT = httpx.MockTransport(endless)
            r7 = platforms.scope_import("hackerone", "lab", out_path=str(E.tmp / "tr.yaml"))
            check("pagination bounded; truncation flagged", calls["n"] == platforms.MAX_PAGES
                  and r7["source"]["truncated"] and "TRUNCATED" in (E.tmp / "tr.yaml").read_text())
        finally:
            platforms._SLEEP = orig_sleep
        r8 = platforms.scope_import("bugcrowd", "lab", out_path=str(E.tmp / "evil.sh"), from_file=str(bc))
        check("out_path must be a .yaml/.yml file", r8["status"] == "error")


def test_report_draft():
    print("\n[4 report drafts: verified only, never submitted]")
    with eng() as E:
        f = evidence.add_finding("Reflected header on /api", "http://127.0.0.1:9/api", tool="http_repeat",
                                 notes=f"seen with Authorization: Bearer {BEARER}")
        r = platforms.report_draft(f["finding_id"], "hackerone")
        check("candidate finding refused", r["status"] == "refused")
        evidence.update_finding(f["finding_id"], verification_status="verified")
        r = platforms.report_draft(f["finding_id"], "hackerone")
        check("verified finding -> draft", r["status"] == "ok" and r["submitted"] is False, str(r)[:200])
        text = Path(r["path"]).read_text()
        check("HackerOne form sections", "## Steps to reproduce" in text and "## Weakness" in text)
        check("secrets redacted in draft", BEARER not in text)
        check("draft inside the engagement", str(sessionmod.engagement_dir(None)) in r["path"])
        r = platforms.report_draft(f["finding_id"], "bugcrowd")
        check("Bugcrowd form", "VRT category" in Path(r["path"]).read_text())
        check("unknown platform rejected", platforms.report_draft(f["finding_id"], "x")["status"] == "error")


def make_drop(d: Path, items: list, manifest: bool = True, good_hash: bool = True, fmt="engramsec-burp-drop/1",
              name="engramsec-1.json") -> Path:
    import base64
    import hashlib
    doc = {"format": fmt, "items": [{"url": u, "method": "GET",
                                    "request_b64": base64.b64encode(rq.encode("latin-1")).decode(),
                                    "response_b64": base64.b64encode(rs.encode("latin-1")).decode()}
                                   for u, rq, rs in items]}
    f = d / name
    f.write_bytes(json.dumps(doc).encode())
    if manifest:
        h = hashlib.sha256(f.read_bytes()).hexdigest() if good_hash else "0" * 64
        (d / (name + ".sha256")).write_text(h + "\n")
    return f


def test_burp_drop():
    print("\n[Burp Montoya drop import (manifest, scope, redaction, dedup)]")
    import evidence
    with eng() as E:
        r = bb.import_drop()
        check("drop import without PENTEST_MCP_BURP_DROP refused", r["status"] == "error")
        d = E.tmp / "drop"
        d.mkdir(mode=0o700)
        os.environ["PENTEST_MCP_BURP_DROP"] = str(d)
        d.chmod(0o777)
        check("group/world-writable drop dir refused", bb.import_drop()["status"] == "error")
        d.chmod(0o700)
        link = E.tmp / "droplink"
        link.symlink_to(d)
        os.environ["PENTEST_MCP_BURP_DROP"] = str(link)
        check("symlinked drop dir refused", bb.import_drop()["status"] == "error")
        os.environ["PENTEST_MCP_BURP_DROP"] = str(d)
        req = ("GET /a?token=SECRETQ1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer SECRETH2\r\n"
               "Cookie: sid=SECRETC3\r\n\r\n")
        rsp = "HTTP/1.1 200 OK\r\nSet-Cookie: s=SECRETS4\r\n\r\npassword=SECRETB5"
        make_drop(d, [("http://127.0.0.1/a?token=SECRETQ1", req, rsp)], manifest=False, name="nomani.json")
        make_drop(d, [("http://127.0.0.1/a", req, rsp)], good_hash=False, name="badhash.json")
        make_drop(d, [("http://127.0.0.1/a", req, rsp)], fmt="other/1", name="badfmt.json")
        f = make_drop(d, [("http://127.0.0.1/a?token=SECRETQ1", req, rsp), ("http://10.9.9.9/x", req, rsp)])
        r = bb.import_drop()
        rej = {x["file"]: x["reason"] for x in r["rejected_files"]}
        check("missing manifest rejected (fail closed)", "nomani.json" in rej and (d / "nomani.json").exists())
        check("manifest mismatch rejected", "mismatch" in rej.get("badhash.json", ""))
        check("unknown format rejected", "badfmt.json" in rej)
        check("in-scope item imported as candidate evidence", r["imported"] == 1 and r["items"][0]["evidence_id"],
              json.dumps(r)[:400])
        check("out-of-scope item skipped, never imported", r["skipped_out_of_scope"]
              and r["skipped_out_of_scope"][0]["url"].startswith("http://10.9.9.9"))
        ev = evidence.load_evidence(r["items"][0]["evidence_id"])
        blob = json.dumps(ev) if ev else "".join(p.read_text(errors="ignore") for p in E.tmp.rglob("*.json")
                                                if "processed" not in str(p))
        allj = "".join(p.read_text(errors="ignore") for p in (E.tmp / "sessions").rglob("*") if p.is_file())
        check("no secret anywhere in engagement state (evidence, trace, findings)",
              ev is not None and not any(x in allj for x in ("SECRETH2", "SECRETC3", "SECRETS4", "SECRETB5", "SECRETQ1")),
              [x for x in ("SECRETH2", "SECRETC3", "SECRETS4", "SECRETB5", "SECRETQ1") if x in allj])
        check("secrets re-redacted on import (header/cookie/query/body)",
              not any(x in blob for x in ("SECRETH2", "SECRETC3", "SECRETS4", "SECRETB5", "SECRETQ1")))
        check("imported item is a candidate, never verified",
              all(x["verification_status"] != "verified" for x in evidence.list_findings()))
        check("processed file archived by SHA-256 (not deleted)", not f.exists()
              and len(list((d / "processed").glob("*.json"))) == 1)
        f2 = make_drop(d, [("http://127.0.0.1/a?token=SECRETQ1", req, rsp), ("http://10.9.9.9/x", req, rsp)],
                       name="engramsec-replay.json")
        r2 = bb.import_drop()
        check("replayed identical drop not imported twice", r2["imported"] == 0 and r2["duplicates_ignored"] == 1
              and not f2.exists())


def main() -> int:
    for t in (test_burp, test_burp_restrictions, test_burp_drop, test_platform_import, test_report_draft):
        try:
            t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised", False, repr(e))
    print("=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
