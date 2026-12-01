#!/usr/bin/env python3
"""Step 3 — usage metrics, token-efficiency analysis, output flags (no pytest)."""
from __future__ import annotations

import asyncio
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import artifacts
import engagement as E
import evidence
import metrics
import output_flags as OF
import session as sessionmod
import trace as tracemod
from config import load_config, set_config
from tests import web_lab
from tools import web_surface as ws, webcore

PASS, FAIL = [], []
LAB = web_lab.start()


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, name="mt", mode="ctf", scope=None):
        self.name, self.mode, self.scope = name, mode, scope

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="mt-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        sessionmod.session_start(self.name, "127.0.0.1", scope=self.scope)
        LAB.clear()
        self.dir = Path(self.tmp) / self.name
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def events(e, name=None):
    p = e.dir / "metrics" / "events.ndjson"
    rows = [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
    return [r for r in rows if name is None or r["event"] == name]


def fin(tool, target, out):
    return tracemod.finalize_tool(tool, target, {}, out)


def ran(stdout="ok", rc=0, **extra):
    return {"status": "ran", "result": {"cmd": ["x"], "returncode": rc, "stdout": stdout}, **extra}


# ====================================================================== accounting


def test_byte_accounting():
    print("\n[byte accounting: MCP responses, artifacts, executions]")
    import server
    with engagement() as e:
        r = asyncio.run(server.mcp.call_tool("hypothesis_list", {}))
        ev = events(e, "mcp_response")
        check("every MCP response metered", len(ev) == 1 and ev[0]["tool"] == "hypothesis_list")
        check("measured bytes == serialized response bytes",
              ev[0]["bytes"] == len(r.model_dump_json(exclude_none=True).encode()))
        big = "A" * 50_000 + "\nend\n"
        out = fin("scan_quick", "127.0.0.1", ran(big + "Nmap done"))
        ev_id = tracemod.get_event(out["run_id"])["evidence_refs"][0]
        x = events(e, "tool_execution")
        check("tool execution counted with status", x and x[-1]["tool"] == "scan_quick" and x[-1]["status"] == "ran")
        fin("smb_enum", "127.0.0.1:445", ran(rc=2))
        tracemod.finalize_tool("http_probe", "http://x/", {}, {"status": "denied", "reason": "out of scope",
                                                               "result": {"denied": True}})
        tracemod.finalize_tool("katana", "http://127.0.0.1/", {}, {"status": "unavailable", "result": {}})
        s = metrics.metrics_summary()
        check("failed / denied / skipped separated", s["executions"]["failed"] == 1 and s["executions"]["denied"] == 1
              and s["executions"]["skipped"] == 1, json.dumps(s["executions"]))
        rd = artifacts.artifact_read(ev_id, limit=1000)
        a = events(e, "artifact_read")[-1]
        check("artifact read: bytes read from disk vs returned", a["bytes_read"] >= 50_000
              and a["bytes_returned"] == len(json.dumps(rd, default=str).encode()) and a["full"] is False)
        p2 = artifacts.artifact_read(ev_id, limit=200000)
        check("oversized field never returned whole (MAX_READ)", events(e, "artifact_read")[-1]["full"] is False
              and p2["next_offset"] is not None)
        small = fin("scan_quick", "127.0.0.2", ran("22/tcp open\nNmap done"))
        small_ev = tracemod.get_event(small["run_id"])["evidence_refs"][0]
        artifacts.artifact_read(small_ev, limit=200000)
        check("full raw retrieval recognised", events(e, "artifact_read")[-1]["full"] is True)
        artifacts.artifact_read(ev_id, grep="end")
        artifacts.artifact_search("AAAA")
        artifacts.artifact_search("Nmap")  # second search reuses the index (cache hits)
        s = metrics.metrics_summary()
        check("artifact reads + distinct + reuse%", s["artifacts"]["reads"] == 4 and s["artifacts"]["distinct_read"] == 2
              and abs(s["efficiency"]["artifact_reuse_pct"] - 50.0) < 0.1, json.dumps(s["artifacts"]))
        check("full raw retrievals counted", s["artifacts"]["full_raw_retrievals"] == 1)
        se = events(e, "artifact_search")
        check("search metered by hash, query text not stored", se[0]["query_sha"] == metrics.sha("AAAA")
              and "AAAA" not in (e.dir / "metrics" / "events.ndjson").read_text())
        check("index cache hits/misses recorded", s["artifacts"]["index_cache"]["hits"] >= 1
              and s["artifacts"]["index_cache"]["misses"] >= 1, json.dumps(s["artifacts"]["index_cache"]))
        disk = sum(p.stat().st_size for p in (e.dir / "raw").rglob("*") if p.is_file())
        check("stored bytes measured from disk", s["measured_bytes"]["stored_evidence_raw"] == disk)
        check("tokens labelled as estimates", "estimate" in s["estimated_tokens"]["note"]
              and s["estimated_tokens"]["returned_via_mcp"] == round(s["measured_bytes"]["returned_via_mcp"] / 4))
        check("bytes and estimated tokens kept separate",
              set(s["measured_bytes"]) & set(s["estimated_tokens"]) == {"returned_via_mcp", "methodology_loaded"}
              and all(isinstance(v, int) for k, v in s["measured_bytes"].items()))
        check("context savings estimate present & labelled",
              s["efficiency"]["estimated_context_savings_bytes"] > 0 and "ESTIMATE" in s["efficiency"]["savings_basis"])


def test_methodology_checkpoint_resume():
    print("\n[methodology, checkpoint and resume sizes]")
    import methodology as M
    with engagement() as e:
        M.methodology_show("ctf.network.smb-enumeration")
        E.checkpoint_create(reason="manual")
        r = E.engagement_resume()
        s = metrics.metrics_summary()
        check("skill loading bytes", s["methodology"]["by_kind"].get("skill", {}).get("bytes", 0) > 500)
        check("checkpoint size recorded", 0 < s["checkpoint"]["last_bytes"] <= 4000
              and s["checkpoint"]["last_md_bytes"] > 0)
        check("resume context size recorded", s["resume"]["last_bytes"] == len(json.dumps(r, default=str).encode()))
        es = E.engagement_summary()
        check("engagement_summary includes compact metrics", "metrics" in es
              and "estimated_tokens_returned" in es["metrics"] and len(json.dumps(es["metrics"])) < 800)


def test_scan_cache():
    print("\n[scan cache hits/misses, duplicate scans avoided — real lab]")
    with engagement() as e:
        asyncio.run(ws.vhost_enum(LAB.base, domain="lab.test"))
        n_req = len(LAB.log)
        again = asyncio.run(ws.vhost_enum(LAB.base, domain="lab.test"))
        sc = events(e, "scan_cache")
        check("first run = miss, repeat = hit", [x["hit"] for x in sc] == [False, True], str(sc))
        check("cache hit sent no requests", again.get("cached") and len(LAB.log) == n_req)
        s = metrics.metrics_summary()
        check("duplicate scans avoided", s["efficiency"]["duplicate_scans_avoided"] == 1
              and s["efficiency"]["scan_cache_hit_rate_pct"] == 50.0)
        asyncio.run(ws.vhost_enum(LAB.base, domain="lab.test", force=True))
        check("force=True bypasses cache without a hit/miss record", len(events(e, "scan_cache")) == 2)


# ====================================================================== flags


def test_flag_detection():
    print("\n[output flag detection]")
    with engagement() as e:
        cands = [f"p{i}.wild.test" for i in range(8)] + ["dev.lab.test"]
        w = asyncio.run(ws.vhost_enum(LAB.base, candidates=cands))
        check("real lab catch-all vhosts -> wildcard_response flag",
              any(f["type"] == "wildcard_response" for f in w.get("output_flags", [])), str(w.get("output_flags")))
        rows = [{"url": f"http://h/{i}", "status": 200, "length": 1234} for i in range(30)]
        o = fin("web_dir_scan", "http://h/", ran(results=rows, length_analysis={"wildcard_suspected": [
            {"status": 200, "length": 1234, "count": 30}]}))
        check("web wildcard", {"wildcard_response"} <= {f["type"] for f in o["output_flags"]})
        o = fin("web_dir_scan", "http://h2/", ran(baseline=[{"status": 200, "length": 99}, {"status": 200, "length": 99}]))
        check("fake 404 (soft-404 calibration)", any(f["type"] == "fake_404" for f in o["output_flags"]))
        o = fin("http_probe", "http://h3/", ran(status_code=200, title="Page Not Found"))
        check("fake 404 (200 + not-found title)", any(f["type"] == "fake_404" for f in o["output_flags"]))
        o = fin("scan_tcp", "10.0.0.9", ran("Starting Nmap 7.95\n22/tcp open ssh\n"))
        check("malformed (truncated nmap)", any(f["type"] == "malformed_output" for f in o["output_flags"]))
        o = fin("ffuf_fuzz", "http://h4/", ran(parse_error="invalid json at line 3"))
        check("malformed (parser error)", any(f["type"] == "malformed_output" for f in o["output_flags"]))
        o = fin("nikto_scan", "http://h5/", ran("X" * 1_200_000))
        check("large output", any(f["type"] == "large_output" for f in o["output_flags"]))
        rows = [{"url": f"http://h6/{i}", "status": 302, "length": 0, "redirect": "/login"} for i in range(20)]
        o = fin("web_dir_scan", "http://h6/", ran(results=rows))
        types = {f["type"] for f in o["output_flags"]}
        check("repeated identical + same-redirect", {"repeated_identical", "unusual_http"} <= types, str(types))
        o = fin("web_dir_scan", "http://h7/", ran(status_histogram={"429": 15, "200": 5}))
        check("unusual http (throttling)", any("429" in f["reason"] for f in o["output_flags"]))
        o = fin("web_dir_scan", "http://h8/", ran(status_histogram={"403": 50}))
        check("unusual http (blanket 403)", any("403" in f["reason"] for f in o["output_flags"]))
        o = tracemod.finalize_tool("http_probe", "http://evil/", {}, {"status": "denied", "result": {
            "denied": True, "denied_reason": "target is out_of_scope (excluded)"}})
        check("scope anomaly (denied by scope)", any(f["type"] == "scope_anomaly" for f in o["output_flags"]))
        o = fin("web_dir_scan", "http://h9/", ran(redirects_out_of_scope=[{"url": "x", "location": "http://o/"}],
                                                  scope_filtered_words=12))
        check("scope anomaly (offscope redirect + filtered wordlist)",
              sum(f["type"] == "scope_anomaly" for f in o["output_flags"]) == 2)
        same = "identical catch-all proxy page " * 20
        for t in ("10.0.0.21", "10.0.0.22", "10.0.0.23"):
            o = fin("http_probe", t, ran(same))
        check("cross-target identical output", any(f["type"] == "repeated_identical" for f in o["output_flags"]))
        f = OF.output_flags_list(type="fake_404")["flags"][0]
        full = OF.output_flags_show(f["id"])["flag"]
        check("flag fields: type/reason/source/ts/requires_review",
              all(k in full for k in ("type", "reason", "source_artifact", "ts", "requires_review"))
              and full["source_artifact"].startswith("ev-") and full["requires_review"] is True)
        check("flags never verified vulnerabilities", full["verified_vulnerability"] is False)
        check("flag types all covered", set(OF.FLAG_TYPES) <= {x["type"] for x in OF.output_flags_list(limit=200)["flags"]})


def test_false_positive_handling():
    print("\n[false-positive handling & no side effects]")
    with engagement() as e:
        normal = [{"url": f"http://h/{p}", "status": s, "length": ln} for p, s, ln in
                  [("admin", 301, 0), ("login", 200, 512), ("api", 401, 30), ("img", 301, 0), ("css", 403, 199),
                   ("index.php", 200, 2048), ("robots.txt", 200, 40), ("x", 200, 77), ("y", 500, 10), ("z", 200, 88),
                   ("b", 302, 0)]]
        o = fin("web_dir_scan", "http://h/", ran(results=normal, baseline=[{"status": 404, "length": 9}],
                                                 status_histogram={"200": 6, "301": 2, "302": 1, "401": 1, "500": 1}))
        check("normal varied output -> no flags", not o.get("output_flags"), str(o.get("output_flags")))
        few = [{"url": f"http://h/{i}", "status": 200, "length": 5} for i in range(5)]
        check("small result sets not judged", not fin("web_dir_scan", "http://h1/", ran(results=few)).get("output_flags"))
        check("nmap with trailer -> no flag",
              not fin("scan_quick", "10.0.0.5", ran("22/tcp open ssh\nNmap done: 1 IP")).get("output_flags"))
        n_find = len(evidence.list_findings())
        o = fin("web_dir_scan", "http://h2/", ran(baseline=[{"status": 200, "length": 5}]))
        fid = o["output_flags"][0]["id"]
        check("flags create no findings", len(evidence.list_findings()) == n_find)
        r = OF.output_flag_review(fid, "false_positive", note="custom 404 page with 200; verified manually")
        check("review recorded (append-only)", r["flag"]["status"] == "false_positive"
              and r["flag"]["requires_review"] is False and len(r["flag"]["reviews"]) == 1)
        o2 = fin("web_dir_scan", "http://h2/", ran(baseline=[{"status": 200, "length": 5}]))
        f2 = OF.output_flags_show(o2["output_flags"][0]["id"])["flag"]
        check("identical later flag suppressed, linked to decision", f2["status"] == "suppressed"
              and f2["suppressed_by"] == fid and f2["requires_review"] is False)
        check("other targets still flagged", fin("web_dir_scan", "http://h3/", ran(
            baseline=[{"status": 200, "length": 5}]))["output_flags"][0]["requires_review"] is True)
        check("invalid review status rejected", OF.output_flag_review(fid, "verified")["status"] == "error")
        evs = tracemod.list_events(tool="web_dir_scan")
        check("trace output hash unaffected by flags", all("output_flags" not in json.dumps(x.get("args") or {})
                                                            for x in evs))
        ev = evidence.load_evidence(evs[-1]["evidence_refs"][0])
        check("evidence unaffected by flags", "output_flags" not in json.dumps(ev, default=str))


def test_secret_redaction():
    print("\n[secret redaction]")
    with engagement() as e:
        secret = "S3cr3tPassw0rd!"
        evidence.register_secret(secret)
        fin("http_probe", f"http://user:{secret}@h/", ran(status_code=200, title="404 Not Found"))
        metrics.record("methodology_load", item=f"x-{secret}", kind="skill", bytes=1)
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-"
        metrics.record("artifact_read", artifact_id=jwt, bytes_read=1)
        metrics.record("mcp_response", tool="x", bytes=1, password=secret, body="<html>" + secret)
        blob = "".join(p.read_text() for p in (e.dir / "metrics").glob("*.ndjson"))
        check("registered secret absent from metrics + flags", secret not in blob)
        check("JWT absent", jwt not in blob)
        check("non-whitelisted fields dropped (no bodies)", "<html>" not in blob and '"password"' not in blob)


def test_rotation():
    print("\n[file rotation & aggregation]")
    with engagement() as e:
        old = metrics.ROTATE_BYTES
        metrics.ROTATE_BYTES = 4000
        try:
            for i in range(300):
                metrics.record("mcp_response", tool=f"t{i % 3}", bytes=100)
            d = e.dir / "metrics"
            segs = sorted(d.glob("events-*.ndjson.gz"))
            check("rotated into gzip segments", len(segs) >= 3 and (d / "events.ndjson").stat().st_size < 4000)
            s = metrics.metrics_summary()
            check("aggregates exact across rotation", s["mcp"]["responses"] == 300
                  and s["measured_bytes"]["returned_via_mcp"] == 30000)
            (d / "rollup.json").write_text("{corrupt")
            check("corrupt rollup rebuilt from segments", metrics.metrics_summary()["mcp"]["responses"] == 300)
            with gzip.open(segs[0], "rt") as f:
                check("segments are immutable event logs", all(json.loads(x)["event"] in metrics.EVENTS for x in f))
            x = metrics.metrics_export(event="mcp_response", fmt="csv")
            check("export includes rotated segments, returns path not events",
                  x["events"] == 300 and Path(x["path"]).exists() and "events_list" not in x and x["bytes"] > 0)
            with open(d / "events.ndjson", "a") as f:
                f.write('{"event":"mcp_resp')  # torn final line
            check("torn line tolerated", metrics.metrics_summary()["mcp"]["responses"] == 300)
        finally:
            metrics.ROTATE_BYTES = old


def test_concurrency_and_isolation():
    print("\n[concurrent writers & engagement isolation]")
    tmp = tempfile.mkdtemp(prefix="mt-proc-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "PENTEST_MCP_METRICS_ROTATE_BYTES": "20000"}
    cli = [sys.executable, str(REPO / "cli.py")]
    try:
        for eng in ("eng-a", "eng-b"):
            subprocess.run(cli + ["session-start", eng, "10.0.0.5"], env=env, capture_output=True, timeout=60)
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(REPO)!r})
            import metrics
            for i in range(400):
                metrics.record("mcp_response", tool="w" + sys.argv[1], bytes=10)
        """)
        procs = [subprocess.Popen([sys.executable, "-c", code, str(i)], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                                  stderr=subprocess.PIPE) for i in range(4)]
        errs = [p.communicate(timeout=180)[1] for p in procs]
        check("4 concurrent writers succeed", all(p.returncode == 0 for p in procs), b"".join(errs)[-300:])
        sa = json.loads(subprocess.run(cli + ["metrics", "summary"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                                       capture_output=True, text=True, timeout=60).stdout)
        sb = json.loads(subprocess.run(cli + ["metrics", "summary"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-b"},
                                       capture_output=True, text=True, timeout=60).stdout)
        check("no lost events under concurrency + rotation", sa["mcp"]["responses"] == 1600
              and sa["measured_bytes"]["returned_via_mcp"] == 16000, json.dumps(sa["mcp"]))
        check("rotation happened during concurrency", len(list((Path(tmp) / "eng-a" / "metrics").glob("*.gz"))) >= 1)
        check("other engagement isolated", sb["mcp"]["responses"] == 0)
        s = subprocess.run([sys.executable, str(REPO / "scripts/metrics/metrics_summary.py")],
                           env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"}, capture_output=True, text=True, timeout=60)
        check("standalone script == CLI", json.loads(s.stdout)["mcp"]["responses"] == 1600)
        f = subprocess.run(cli + ["output-flags", "list"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                           capture_output=True, text=True, timeout=60)
        check("CLI output-flags list", json.loads(f.stdout)["status"] == "ok")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_no_engagement_and_interfaces():
    print("\n[no-op without engagement; MCP interfaces]")
    tmp = tempfile.mkdtemp()
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = Path(tmp), Path(tmp) / "_c.json"
    sessionmod.clear_pin()
    os.environ.pop("PENTEST_MCP_ENGAGEMENT", None)
    try:
        metrics.record("mcp_response", tool="x", bytes=1)
        check("no engagement -> no metrics written, no error", not any(Path(tmp).rglob("events.ndjson")))
        check("summary errors cleanly", metrics.metrics_summary()["status"] == "error")
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        shutil.rmtree(tmp, ignore_errors=True)
    import server
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("MCP tools exposed", {"metrics_summary", "metrics_export", "output_flags_list", "output_flags_show",
                                "output_flag_review"} <= names)


def main():
    print("=" * 70)
    print("Step 3: metrics & output flags tests")
    print("=" * 70)
    for t in [test_byte_accounting, test_methodology_checkpoint_resume, test_scan_cache, test_flag_detection,
              test_false_positive_handling, test_secret_redaction, test_rotation, test_concurrency_and_isolation,
              test_no_engagement_and_interfaces]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    web_lab.stop()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
