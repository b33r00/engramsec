#!/usr/bin/env python3
"""P6 close-out tests (self-contained; no pytest).

  1. screenshot scope enforcement: every browser request through the scope proxy
  2. engagement-wide rate budget shared across concurrent scanner PROCESSES
  3. real-binary integration audit (feroxbuster/katana/gau/gowitness/dirsearch):
     runs against the local lab when the binary is installed, SKIP otherwise
  4. artifact retrieval layer + context compaction of large raw outputs

Lab: tests/web_lab.py — in-scope server on 127.0.0.1 and an OUT-OF-SCOPE server
on 127.0.0.2 that must never receive a request.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import httpx

import artifacts
import evidence
import ratelimit
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, set_config
from tests import web_lab
from tools import scope_proxy, web, web_surface as ws, webcore
from tools.scope_proxy import ScopeProxy

PASS, FAIL, SKIP = [], [], []
LAB = web_lab.start()
UNTESTED: dict[str, str] = {}


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


class engagement:
    def __init__(self, mode="ctf", scope=None, **cfg):
        self.mode, self.scope, self.cfg = mode, scope, cfg

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="p6c-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope))
        sessionmod.session_start("p6c", "127.0.0.1", scope=self.scope)
        for k, v in self.cfg.items():
            set_config(get_config().with_overrides(**{k: v}))
        LAB.clear()
        webcore.LIMITER.reset_stats()
        return Path(self.tmp) / "p6c"

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def wordlist(n=30, name="wl"):
    d = tempfile.mkdtemp(prefix="p6cwl-")
    p = os.path.join(d, f"{name}.txt")
    words = ["admin", "backup.zip", "config.php.bak", ".git/HEAD", "about"] + [f"nope{i}" for i in range(n)]
    Path(p).write_text("\n".join(words) + "\n")
    return p


def max_in_window(ts: list[float], window: float = 1.0) -> int:
    ts = sorted(ts)
    best, j = 0, 0
    for i in range(len(ts)):
        while ts[i] - ts[j] >= window:
            j += 1
        best = max(best, i - j + 1)
    return best


# ====================================================== 1. screenshot scope proxy


def test_proxy_unit():
    print("\n[scope proxy: per-request enforcement (no browser)]")
    if LAB.off_server is None:
        skip("proxy unit", "no 127.0.0.2 loopback alias")
        return
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]):
        async def go():
            async with ScopeProxy(tool="t") as px:
                async with httpx.AsyncClient(proxy=px.url, timeout=10) as c:
                    ok = await c.get(LAB.base + "/about")
                    bad = await c.get(LAB.off_base + "/x")
                # CONNECT tunnels (HTTPS/WSS path)
                r, w = await asyncio.open_connection("127.0.0.1", px.port)
                w.write(f"CONNECT 127.0.0.2:{LAB.off_server.server_address[1]} HTTP/1.1\r\n\r\n".encode())
                await w.drain()
                conn_bad = await r.readline()
                w.close()
                r, w = await asyncio.open_connection("127.0.0.1", px.port)
                w.write(f"CONNECT 127.0.0.1:{LAB.port} HTTP/1.1\r\n\r\n".encode())
                await w.drain()
                conn_ok = await r.readline()
                w.close()
                r, w = await asyncio.open_connection("127.0.0.1", px.port)
                w.write(b"GET /about HTTP/1.1\r\nHost: x\r\n\r\n")
                await w.drain()
                origin = await r.readline()
                w.close()
                return ok, bad, conn_bad, conn_ok, origin, px.summary()
        ok, bad, cb, co, origin, summ = run(go())
        check("in-scope request relayed", ok.status_code == 200 and b"/about page" in ok.content)
        check("out-of-scope request blocked with 403", bad.status_code == 403
              and b"blocked by scope proxy" in bad.content)
        check("out-of-scope CONNECT tunnel refused", b"403" in cb)
        check("in-scope CONNECT tunnel established", b"200" in co)
        check("origin-form (non-proxy) request rejected", b"400" in origin)
        check("off-scope server never contacted", LAB.off_log == [], str(LAB.off_log))
        check("decisions logged", summ["allowed"] >= 2 and summ["blocked"] >= 2, json.dumps(summ))
    with engagement(mode="bugbounty", scope=[]):
        set_config(get_config().with_overrides(scope=[]))
        async def go2():
            async with ScopeProxy() as px:
                async with httpx.AsyncClient(proxy=px.url, timeout=10) as c:
                    return await c.get(LAB.base + "/about")
        check("proxy fails closed without scope", run(go2()).status_code == 403)
    prefs = scope_proxy.firefox_prefs(1234)
    check("firefox profile forces proxy incl. loopback", 'allow_hijacking_localhost", true' in prefs
          and 'no_proxies_on", ""' in prefs and 'network.trr.mode", 5' in prefs
          and 'media.peerconnection.enabled", false' in prefs)
    args = scope_proxy.chromium_args(1234)
    check("chromium flags remove loopback bypass + direct DNS", "--proxy-bypass-list=<-loopback>" in args
          and any(a.startswith("--host-resolver-rules=MAP * ~NOTFOUND") for a in args) and "--disable-quic" in args)


def test_screenshot_enforcement():
    print("\n[screenshot: subresources / iframes / XHR / JS navigation / redirects]")
    engines, _ = ws._screenshot_engines()
    if not engines or LAB.off_server is None:
        skip("screenshot enforcement", "no headless browser or no 127.0.0.2 alias")
        return
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]) as base:
        r = run(ws.screenshot_capture(LAB.base + "/embed"))
        if not r.get("captured"):
            skip("screenshot enforcement", f"browser produced no image: {r.get('attempts')}")
            return
        px = r["scope_proxy"]
        blocked = " ".join(b["target"] for b in px["blocked_sample"])
        check("screenshot taken through proxy", px["enforced"] and "127.0.0.1" in px["hosts_allowed"])
        for what in ("/style.css", "/evil.js", "/pixel.png", "/frame", "/xhr"):
            check(f"off-scope subresource blocked: {what}", what in blocked, blocked[:300])
        check("in-scope subresource still loaded via proxy", any(e["path"] == "/static/app.js" for e in LAB.log))
        check("OFF-SCOPE SERVER RECEIVED NOTHING (/embed)", LAB.off_log == [], str(LAB.off_log))
        check("proxy log stored as evidence",
              evidence.load_evidence(px["log_evidence_id"])["kind"] == "proxy_log")
        check("page's off-scope attempts recorded as candidate observation",
              any("out-of-scope requests" in f["title"] for f in evidence.list_findings()))
        LAB.clear()
        r2 = run(ws.screenshot_capture(LAB.base + "/nav-js"))
        check("JS / meta-refresh navigation off scope blocked",
              "/jsnav" in " ".join(b["target"] for b in r2["scope_proxy"]["blocked_sample"])
              or "/meta" in " ".join(b["target"] for b in r2["scope_proxy"]["blocked_sample"]))
        check("OFF-SCOPE SERVER RECEIVED NOTHING (/nav-js)", LAB.off_log == [], str(LAB.off_log))
        r3 = run(ws.screenshot_capture(LAB.base + "/redirect-out"))
        check("redirect off scope -> no screenshot", r3["status"] == "denied")

        # fail-closed bypass detection: an "engine" that writes an image without using the proxy
        png = Path(r["screenshot_path"])
        orig_cmd, orig_eng = ws._shot_cmd, ws._screenshot_engines
        ws._shot_cmd = lambda eng, url, work, out, w, h, port: ["cp", str(png), str(out)]
        ws._screenshot_engines = lambda pref="auto": (["fake-browser"], [])
        try:
            r4 = run(ws.screenshot_capture(LAB.base + "/about"))
        finally:
            ws._shot_cmd, ws._screenshot_engines = orig_cmd, orig_eng
        check("proxy bypass detected -> image discarded", r4["captured"] is False
              and r4["attempts"][0]["proxy_bypass_suspected"] is True and "bypass" in (r4.get("note") or ""))
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]):
        orig = ws.depman.is_available
        ws.depman.is_available = lambda t: t in ("gowitness", "firefox")
        try:
            eng, notes = ws._screenshot_engines()
        finally:
            ws.depman.is_available = orig
        check("gowitness excluded in bugbounty (cannot force loopback through proxy)",
              eng == ["firefox"] and any("gowitness skipped" in n for n in notes), str((eng, notes)))


# ====================================================== 2. shared rate budget


def test_rate_lease_unit():
    print("\n[rate budget: lease accounting]")
    with engagement(rate_limit=10.0):
        a = run(ratelimit.acquire("ffuf", min_rate=1))
        check("first scanner gets the whole budget", a.rate == 10.0)
        b = ratelimit._try_grant("gobuster", "external", None, 1.0, 60)
        check("second scanner gets nothing while budget is leased", b is None)
        snap = ratelimit.snapshot()
        check("leased never exceeds budget", snap["leased"] <= snap["budget"])
        a.release()
        b = ratelimit._try_grant("gobuster", "external", None, 1.0, 60)
        check("released share cools down for one window", b is None)
        time.sleep(ratelimit.COOLDOWN_S + 0.05)
        b = ratelimit._try_grant("gobuster", "external", None, 1.0, 60)
        check("budget available again after cooldown", b is not None and b.rate == 10.0)
        b.release()
        time.sleep(ratelimit.COOLDOWN_S + 0.05)
        # partial grants: want 4 + remaining 6
        c = ratelimit._try_grant("a", "external", 4, 1.0, 60)
        d = ratelimit._try_grant("b", "external", None, 1.0, 60)
        check("partial leases sum to budget", c.rate == 4 and d.rate == 6)
        c.release(); d.release()
        time.sleep(ratelimit.COOLDOWN_S + 0.05)
        # stale lease from a dead process is pruned
        with ratelimit._locked() as st:
            st["leases"]["dead"] = {"pid": 999999, "tool": "x", "kind": "external", "rate": 10,
                                    "expires_at": time.time() + 999}
        check("dead-process lease pruned", ratelimit.snapshot()["leased"] == 0)
        busy = run(ratelimit.acquire("x", min_rate=1, wait_timeout=5))
        timed_out = False
        try:
            run(ratelimit.acquire("y", min_rate=1, wait_timeout=0.5))
        except ratelimit.RateBudgetBusy:
            timed_out = True
        busy.release()
        check("waiting scanner times out cleanly when budget stays busy", timed_out)
        fl = webcore.rate_flags("ffuf", 10, 5)
        check("ffuf flag uses the LEASED rate with pacing margin", fl[fl.index("-rate") + 1] == "4", str(fl))
        check("feroxbuster per-directory limit made global (--scan-limit 1)",
              "--scan-limit" in webcore.rate_flags("feroxbuster", 10, 5))
    with engagement(rate_limit=0.5):
        r = run(web.web_dir_scan(LAB.base, wordlist=wordlist(2), tool="ffuf"))
        check("sub-1 req/s budget refused for external scanners", r["status"] == "denied"
              and "cannot be expressed" in r["reason"], r.get("reason"))
    with engagement():
        check("no rate limit -> no-op lease", run(ratelimit.acquire("z")).rate is None)


def test_rate_cross_process():
    print("\n[rate budget: concurrent scanner PROCESSES share one engagement limit]")
    if not shutil.which("ffuf"):
        skip("cross-process rate", "ffuf not installed")
        return
    tmp = tempfile.mkdtemp(prefix="p6crate-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "CTF_RECON_RATE_LIMIT": "8"}
    try:
        subprocess.run([sys.executable, str(REPO / "cli.py"), "session-start", "rate", "127.0.0.1"],
                       env=env, capture_output=True, timeout=60)
        LAB.clear()
        procs = [subprocess.Popen([sys.executable, str(REPO / "cli.py"), "web-dir", LAB.base,
                                   "--wordlist", wordlist(20, f"w{i}"), "--tool", "ffuf", "--force",
                                   "--no-calibrate"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                 for i in range(3)]
        t0 = time.monotonic()
        outs = [p.communicate(timeout=300) for p in procs]
        dt = time.monotonic() - t0
        ts = [e["ts"] for e in LAB.log]
        worst = max_in_window(ts)
        results = [json.loads(o[0]) for o in outs]
        check("all 3 concurrent scans ran", all(r["status"] == "ran" for r in results),
              str([r.get("status") for r in results]))
        check(f"combined rate <= budget (worst 1s window: {worst} req, budget 8)", worst <= 8, f"{worst}")
        check("total requests took >= requests/budget", dt >= (len(ts) / 8) * 0.8,
              f"{len(ts)} req in {dt:.1f}s")
        # without the shared budget each ffuf would have run at 8 req/s concurrently (~24 req/s)
        check("each scanner received a lease <= budget",
              all("-rate" in r["result"]["cmd"] and int(r["result"]["cmd"][r["result"]["cmd"].index("-rate") + 1]) <= 8
                  for r in results))
        snap = json.loads((Path(tmp) / "rate" / "ratelimit.json").read_text()) \
            if (Path(tmp) / "rate" / "ratelimit.json").exists() else {"leases": {}}
        check("all leases released after the runs", snap.get("leases") == {}, str(snap))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_rate_native_plus_external():
    print("\n[rate budget: native requests + external scanner in one process]")
    if not shutil.which("ffuf"):
        skip("native+external rate", "ffuf not installed")
        return
    with engagement(rate_limit=8.0):
        async def both():
            return await asyncio.gather(
                ws.vhost_enum(LAB.base, domain="lab.test", force=True),
                web.web_dir_scan(LAB.base, wordlist=wordlist(20), tool="ffuf", force=True, auto_calibrate=False))
        v, d = run(both())
        worst = max_in_window([e["ts"] for e in LAB.log])
        check("both ran", v["status"] == "ran" and d["status"] == "ran", f"{v.get('status')} {d.get('status')}")
        check(f"combined native+ffuf rate <= budget (worst window {worst})", worst <= 8, str(worst))
        time.sleep(0.5)  # native lease is released after the idle delay
        check("no leases left behind", ratelimit.snapshot()["leased"] == 0, str(ratelimit.snapshot()))


# ====================================================== 3. real-binary audit


def test_binary_integrations():
    print("\n[real-binary integration audit against the local lab]")
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]):
        for tool in ("feroxbuster", "dirsearch"):
            if not shutil.which(tool):
                UNTESTED[tool] = "binary not installed"
                skip(f"{tool} real run", "not installed — command construction audited only")
                continue
            r = run(web.web_dir_scan(LAB.base, wordlist=wordlist(10), tool=tool, extensions="bak", force=True))
            urls = {x["url"].replace(LAB.base, "") for x in r.get("results", [])}
            check(f"{tool}: real scan parsed into normalized schema", r["status"] == "ran"
                  and r["tool_used"] == tool and "/admin" in urls, str(urls))
            check(f"{tool}: off-scope server untouched", LAB.off_log == [])
        if shutil.which("katana"):
            r = run(ws.sitemap_build(LAB.base, use_katana="always", force=True))
            check("katana: crawl ran through scope proxy", r["crawler"] == "katana" and r["counts"]["in_scope"] > 3,
                  json.dumps(r.get("counts")))
            check("katana: off-scope server untouched", LAB.off_log == [])
        else:
            UNTESTED["katana"] = "binary not installed"
            skip("katana real run", "not installed — built-in crawler path tested instead")
        if shutil.which("gowitness"):
            with engagement(mode="ctf"):
                r = run(ws.screenshot_capture(LAB.base, engine="gowitness"))
                check("gowitness: screenshot via proxy", r.get("captured") and r["engine"] == "gowitness",
                      str(r.get("attempts")))
        else:
            UNTESTED["gowitness"] = "binary not installed"
            skip("gowitness real run", "not installed — firefox engine tested instead")
        UNTESTED.setdefault("gau", "queries public web archives only; cannot be exercised against a local "
                                   "target" + ("" if shutil.which("gau") else " (also not installed)"))
        skip("gau real run", UNTESTED["gau"])
    # static audit of command construction (always runs)
    cmd = web._build_scan_cmd("feroxbuster", "http://t/", "wl", "dir", "php,txt", "o", 5, "200,301", "404",
                              None, None, None, 0, True, 10, rate=4)
    check("feroxbuster cmd: no link extraction, no recursion, space-separated -x, global rate",
          "--dont-extract-links" in cmd and "-n" in cmd and cmd[cmd.index("-x") + 1:cmd.index("-x") + 3] == ["php", "txt"]
          and "--scan-limit" in cmd and "--rate-limit" in cmd)
    cmd = web._build_scan_cmd("dirsearch", "http://t/", "wl", "dir", "bak", "o", 5, None, "404",
                              None, None, None, 0, True, 10, rate=4)
    check("dirsearch cmd: forced extensions + json output + max-rate",
          "-f" in cmd and "--format" in cmd and "--max-rate" in cmd)
    cmd = web._build_scan_cmd("gobuster", "http://t/", "wl", "dir", "", "o", 5, None, None,
                              None, None, None, 0, True, 10, rate=4)
    check("gobuster cmd: 1 thread + delay for leased rate", "--delay" in cmd and "333ms" in cmd, str(cmd))


# ====================================================== 4. artifacts + compaction


def test_artifact_layer():
    print("\n[artifact retrieval: list / search / read / metadata / asset_show]")
    with engagement() as base:
        run(ws.sitemap_build(LAB.base))
        d = run(web.web_dir_scan(LAB.base, wordlist=wordlist(5), tool="ffuf"))
        f = run(webcore.fetch(LAB.base + "/echo", headers={"Authorization": "Bearer ARTSECRET",
                                                          "Cookie": "sid=ARTCOOKIE"}))
        lst = artifacts.artifact_list(limit=5)
        check("artifact_list compact rows + pagination", lst["count"] == 5 and lst["more"]
              and all({"id", "kind", "tool", "target", "created_at", "size_bytes", "summary"} <= set(a)
                      and set(a) <= {"id", "kind", "tool", "target", "created_at", "size_bytes", "summary",
                                     "name", "type", "scope_status", "integrity"}
                      for a in lst["artifacts"]))
        check("artifact_list response small", len(json.dumps(lst)) < 4000, str(len(json.dumps(lst))))
        check("filter by kind", all(a["kind"] == "http" for a in artifacts.artifact_list(kind="http")["artifacts"]))
        total = lst["total"]
        evidence.store_evidence("command", "manual", "x", {"command": ["echo"], "stdout": "late"})
        check("index reconciles evidence written later / by other processes",
              artifacts.artifact_list()["total"] == total + 1)
        s = artifacts.artifact_search("Lab Shop")
        check("artifact_search returns ids + snippets", s["matches"] >= 1 and s["hits"][0]["id"].startswith("ev-")
              and len(s["hits"][0]["snippet"]) <= 260)
        s2 = artifacts.artifact_search("ARTSECRET")
        check("secrets are not searchable in the FTS index (redacted before tokenizing)", s2["total"] == 0
              and artifacts.artifact_search("ARTCOOKIE")["total"] == 0)
        s2r = artifacts.artifact_search("ARTSECRET", regex=True)
        check("search hits are sanitized (regex path)", s2r["matches"] >= 1
              and "ARTSECRET" not in json.dumps(s2r["hits"]), json.dumps(s2r["hits"])[:300])
        s3 = artifacts.artifact_search(r"/config\.php\.bak", regex=True)
        check("search covers raw scanner output blobs", any(h["field"] == "blob" for h in s3["hits"])
              or s3["matches"] >= 1)
        sf = artifacts.artifact_search("sensitive path")
        check("search covers finding titles", len(sf["findings"]) >= 1)
        hdr = artifacts.artifact_read(f["evidence_id"], field="request.headers")
        check("artifact_read redacts stored credentials", "ARTSECRET" not in hdr["text"]
              and "ARTCOOKIE" not in hdr["text"])
        md = artifacts.artifact_metadata(d["raw_evidence_id"])
        check("metadata: blob info, sizes, no content", md["blob"]["text"] and md["blob"]["size_bytes"] > 0
              and "/admin" not in json.dumps(md))
        check("metadata: back-references to trace runs + findings", md["references"]["trace_runs"]
              and md["references"]["findings"], json.dumps(md["references"]))
        blob = artifacts.artifact_read(d["raw_evidence_id"], field="blob", limit=200)
        check("raw ffuf JSON blob readable (no sidecar collision)", blob["returned_chars"] == 200
              and blob["next_offset"] == 200 and evidence.load_evidence(d["raw_evidence_id"])["kind"]
              == "command_output")
        page = artifacts.artifact_read(f["evidence_id"], field="response.body", grep="Authorization")
        check("grep mode returns matching lines only", page["mode"] == "grep")
        err = None
        try:
            artifacts.artifact_read(f["evidence_id"], field="response.nope")
        except artifacts.ArtifactError as e:
            err = str(e)
        check("unknown field -> clear error", err and "not found" in err)
        shot = run(ws.screenshot_capture(LAB.base))
        if shot.get("captured"):
            a = artifacts.asset_show(shot["screenshot_evidence_id"])
            check("asset_show: path, mime, dims, no bytes", a["mime"] == "image/png" and a["image"]["width"] > 0
                  and Path(a["path"]).exists() and len(json.dumps(a)) < 3000)
            e2 = None
            try:
                artifacts.artifact_read(shot["screenshot_evidence_id"], field="blob")
            except artifacts.ArtifactError as e:
                e2 = str(e)
            check("binary blob never read as text", e2 and "asset_show" in e2)
        else:
            skip("asset_show screenshot", "no screenshot engine produced an image")
        check("asset_show on non-blob -> guidance", artifacts.asset_show(f["evidence_id"])["status"] == "error")
        import server
        names = {t.name for t in run(server.mcp.list_tools())}
        check("5 artifact tools exposed via MCP", {"artifact_list", "artifact_search", "artifact_read",
                                                   "artifact_metadata", "asset_show"} <= names)
        tmp_env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": str(base.parent)}
        c = subprocess.run([sys.executable, str(REPO / "scripts/artifacts/artifact_list.py"), "--limit", "2"],
                           env=tmp_env, capture_output=True, text=True, timeout=60)
        check("standalone artifact script works", c.returncode == 0 and json.loads(c.stdout)["count"] == 2,
              c.stderr[-200:])


def test_context_compaction():
    print("\n[large raw output never auto-loaded into context]")
    from tools.runner import run_command
    with engagement():
        big = run(run_command([sys.executable, "-c", "print('A'*300000)"]))
        check("runner keeps complete output (no 20k truncation)", len(big["stdout"]) >= 300000)
        out = tracemod.finalize_tool("bigtool", "127.0.0.1", {}, {"status": "ran", "result": big})
        so = out["result"]["stdout"]
        meta = out["result"]["context_compacted"]["stdout"]
        check("returned stdout compacted to a preview", len(so) < 6000, str(len(so)))
        check("compaction points at full evidence", meta["total_chars"] >= 300000 and meta["evidence_id"])
        ev = evidence.load_evidence(meta["evidence_id"])
        check("evidence holds the COMPLETE output", len(ev["stdout"]) >= 300000)
        pages, off, got = 0, 0, 0
        while off is not None and pages < 20:
            r = artifacts.artifact_read(meta["evidence_id"], field="stdout", offset=off, limit=20000)
            got += r["returned_chars"]
            off = r["next_offset"]
            pages += 1
        check("full output retrievable by pagination", got >= 300000 and off is None, f"{got} in {pages}")
        lst = tracemod.finalize_tool("listtool", "x", {}, {"status": "ran", "hosts": list(range(500))})
        check("oversized lists cut with pointer", len(lst["hosts"]) == 50 and lst["hosts_compacted"]["total"] == 500)
        small = tracemod.finalize_tool("small", "x", {}, {"status": "ran", "result": {"cmd": ["x"], "returncode": 0,
                                                                                       "stdout": "ok"}})
        check("small outputs untouched", small["result"]["stdout"] == "ok" and "context_compacted" not in small["result"])
    tmp = tempfile.mkdtemp(prefix="p6nc-")
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = Path(tmp), Path(tmp) / "_current.json"
    try:
        out = tracemod.finalize_tool("bigtool", "x", {}, {"status": "ran", "result": {
            "cmd": ["x"], "returncode": 0, "stdout": "B" * 50000}})
        p = out["result"]["context_compacted"]["stdout"].get("path")
        check("no engagement: full output spilled to a local file, not lost",
              p and Path(p).exists() and len(Path(p).read_text()) == 50000)
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        shutil.rmtree(tmp, ignore_errors=True)


def test_json_blob_fix():
    print("\n[P4 fix: .json raw blobs no longer overwrite their metadata sidecar]")
    with engagement():
        d = tempfile.mkdtemp()
        p = Path(d) / "out.json"
        p.write_text('{"results": [1, 2, 3]}')
        rec = evidence.store_evidence_file(str(p), "command_output", "ffuf", "t")
        side = evidence.load_evidence(rec["evidence_id"])
        check("sidecar is an evidence record", side.get("evidence_id") == rec["evidence_id"]
              and side["kind"] == "command_output")
        check("blob kept verbatim under .raw.json", rec["blob_path"].endswith(".raw.json")
              and json.loads(Path(rec["blob_path"]).read_text()) == {"results": [1, 2, 3]})


def main():
    print("=" * 70)
    print(f"P6 close-out tests (lab {LAB.base}, off-scope {LAB.off_base})")
    print("=" * 70)
    for t in [test_proxy_unit, test_screenshot_enforcement, test_rate_lease_unit, test_rate_cross_process,
              test_rate_native_plus_external, test_binary_integrations, test_artifact_layer,
              test_context_compaction, test_json_blob_fix]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    web_lab.stop()
    print("\nUntested real binaries:", json.dumps(UNTESTED, indent=1))
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
