#!/usr/bin/env python3
"""V2.1 local validation against the REAL host (no pytest, nothing leaves 127.0.0.1).

A. Wordlist Manager against the actually installed wordlist roots (read-only; SKIPs
   honestly when a root/collection is absent — SecLists is never downloaded).
B. Real binaries: identity/version of every adapter binary that is installed; real
   ffuf against a local HTTP fixture through web_dir_scan / ffuf_fuzz / adapter_run;
   missing binaries reported unavailable (never installed); the Python `httpx` CLI
   is refused as an impostor by both adapter_run and the v1 http_probe.
subfinder is identity-checked only: running it queries third-party sources, which
this suite never does.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.server
import json
import os
import random
import shutil
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
STATE = tempfile.mkdtemp(prefix="v21lv-state-")
os.environ["PENTEST_MCP_SESSIONS_DIR"] = STATE
sys.path.insert(0, str(REPO))

import adapters  # noqa: E402
import session as sessionmod  # noqa: E402
import wordlist_manager as wlm  # noqa: E402
from config import load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []
VENV_BIN = Path(sys.executable).parent


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


# ====================================================================== A. wordlists (real filesystem)

def _entries(cat):
    e = cat.get("entries") or []
    return list(e.values()) if isinstance(e, dict) else e


def test_wordlists_real_roots():
    print("\n[A wordlist manager against the installed roots]")
    roots = {r["path"]: r for r in wlm.configured_roots()}
    present = [p for p, r in roots.items() if r.get("exists")]
    check("missing default roots are reported, not errors", all("exists" in r for r in roots.values()))
    real = [p for p in present if p.startswith("/usr/share/")]
    if not real:
        skip("real system roots", "no /usr/share wordlist root installed on this host")
        return
    sample_files = []
    for p in real:
        for dp, _, fs in os.walk(p):
            sample_files += [os.path.join(dp, f) for f in fs[:2]]
            if len(sample_files) > 60:
                break
    before = {f: (os.stat(f).st_mtime_ns, os.stat(f).st_size) for f in sample_files if os.path.isfile(f)}
    cat = wlm.scan(refresh=True)
    ents = _entries(cat)
    after = {f: (os.stat(f).st_mtime_ns, os.stat(f).st_size) for f in before}
    check("discovery is read-only (sampled files unmodified)", before == after)
    state_files = [str(x) for x in Path(STATE).rglob("*") if x.is_file()]
    check("catalog state written only under the sessions state dir", state_files
          and all(f.startswith(STATE) for f in state_files))
    check("walk bounded (not truncated by the file cap, or reported)", "truncated" in cat)
    check("every entry lies inside a configured root (no symlink escape)",
          all(any(e["resolved"].startswith(r.rstrip("/") + "/") or e["resolved"] == r
                  for r in [x.get("resolved") or x["path"] for x in cat["roots"]]) for e in ents))
    sec = [e for e in ents if e.get("collection") == "seclists"]
    if sec:
        check(f"SecLists detected where installed ({len(sec)} files)", len(sec) > 100)
    else:
        skip("SecLists", "not installed under any configured root (not downloaded)")
    random.seed(11)
    pool = [e for e in ents if e.get("entries") is not None and 0 < e["size"] < 2_000_000]
    mism = []
    for e in random.sample(pool, min(30, len(pool))):
        raw = Path(e["path"]).read_bytes()
        n = sum(1 for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
        if n != e["entries"] or (e.get("sha256") and hashlib.sha256(raw).hexdigest() != e["sha256"]):
            mism.append(e["path"])
    check("entry counts (comments/blanks excluded) and SHA-256 match an independent recount", not mism, str(mism[:3]))
    by_id = {e["id"]: e for e in ents}
    dup_ok = all(by_id[o]["sha256"] == e["sha256"] for e in ents for o in e.get("same_content_as") or [] if o in by_id)
    check("duplicate content detected by SHA-256 and consistent", dup_ok and "duplicate_groups" in cat)
    creds = [e for e in ents if e.get("primary") == "credentials"]
    for prof in ("default", "small", "medium", "large", "api"):
        sel = wlm.select(profile=prof, purpose="web_content")
        p = (sel.get("selected") or sel.get("wordlist") or {}).get("path") if isinstance(sel, dict) else None
        check(f"profile {prof}: never selects a credential list", p not in {c["path"] for c in creds}, str(p))
    lst = wlm.catalog(action="list", limit=5)
    check("classification confidence surfaced in list rows", all("confidence" in r for r in lst["wordlists"]))
    dirb = "/usr/share/wordlists/dirb/common.txt"
    if os.path.isfile(dirb):
        sel = wlm.resolve(wordlist=dirb, profile="large", purpose="web_content")
        path = getattr(sel, "get", lambda k: None)("path") if isinstance(sel, dict) else None
        check("explicit user path overrides the profile", path and os.path.realpath(path) == os.path.realpath(dirb),
              str(sel)[:200])


def test_wordlist_edge_cases():
    print("\n[A2 unreadable dirs, symlink escape, content-change identity]")
    root = Path(tempfile.mkdtemp(prefix="v21wl-root-"))
    (root / "web").mkdir()
    words = root / "web" / "words.txt"
    words.write_text("# comment\nadmin\n\nrobots.txt\nbackup\n")
    (root / "locked").mkdir()
    (root / "locked" / "x.txt").write_text("a\n")
    (root / "locked").chmod(0)
    (root / "escape.txt").symlink_to("/etc/hostname" if os.path.exists("/etc/hostname") else "/etc/passwd")
    old = os.environ.get("PENTEST_MCP_WORDLIST_ROOTS")
    os.environ["PENTEST_MCP_WORDLIST_ROOTS"] = str(root)
    try:
        cat = wlm.scan(refresh=True)
        ents = [e for e in _entries(cat) if e["path"].startswith(str(root))]
        paths = {e["path"] for e in ents}
        check("unreadable directory handled (no crash, nothing from it)", not any("/locked/" in p for p in paths))
        check("symlink pointing outside the roots is not catalogued", str(root / "escape.txt") not in paths
              or all(e["resolved"].startswith(str(root)) for e in ents))
        w = next((e for e in ents if e["path"] == str(words)), None)
        check("comments/blank lines excluded from the count", w and w["entries"] == 3, str(w)[:200])
        s1 = wlm.resolve(wordlist=str(words))
        words.write_text("# comment\nadmin\nrobots.txt\nbackup\nnew-entry\n")
        s2 = wlm.resolve(wordlist=str(words))
        check("content change changes the wordlist identity (sha256)",
              s1.get("sha256") and s2.get("sha256") and s1["sha256"] != s2["sha256"], str((s1.get("sha256"), s2.get("sha256"))))
        check("existing wordlist never modified by resolution", words.read_text().endswith("new-entry\n"))
    finally:
        (root / "locked").chmod(0o700)
        shutil.rmtree(root, ignore_errors=True)
        if old is None:
            os.environ.pop("PENTEST_MCP_WORDLIST_ROOTS", None)
        else:
            os.environ["PENTEST_MCP_WORDLIST_ROOTS"] = old


# ====================================================================== B. real binaries

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class fixture:
    def __enter__(self):
        self.root = Path(tempfile.mkdtemp(prefix="v21lv-www-"))
        (self.root / "admin").mkdir()
        (self.root / "admin" / "index.html").write_text("<title>admin</title>")
        (self.root / "robots.txt").write_text("User-agent: *\nDisallow: /admin\n")
        (self.root / "index.html").write_text("<title>fixture</title>")
        handler = lambda *a, **k: Quiet(*a, directory=str(self.root), **k)  # noqa: E731
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.tmp = Path(tempfile.mkdtemp(prefix="v21lv-eng-"))
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = self.tmp / "sessions"
        sessionmod.SESSIONS_DIR.mkdir()
        sessionmod.CURRENT_POINTER = sessionmod.SESSIONS_DIR / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode="ctf", output_dir=str(self.tmp / "out")))
        sessionmod.session_start("lv", "127.0.0.1", scope=["127.0.0.1"])
        self.words = self.tmp / "words.txt"
        self.words.write_text("# fixture list\nadmin\nrobots.txt\nnope-404\nmissing\n")
        adapters._IDENTITY_CACHE.clear()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(self.root, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def test_binary_identity():
    print("\n[B1 adapter binaries on this host: identity, version, unavailable when missing]")
    adapters._IDENTITY_CACHE.clear()
    st = run(adapters.status())["adapters"]
    for name, row in st.items():
        if row["installed"] and row["identity_ok"]:
            check(f"{name}: real binary identified (version {row['version']})", bool(row["version"]))
        elif row["installed"]:
            check(f"{name}: installed binary refused by identity check ({row['reason'][:60]})", not row["identity_ok"])
        else:
            check(f"{name}: not installed -> reported, never installed", "never installs" in (row["reason"] or ""))
    for name in ("dnsx", "naabu", "katana", "nuclei", "interactsh"):
        if not st[name]["installed"]:
            skip(f"{name} real-binary run", "binary not installed on this host (fake-binary tests only)")
    py_httpx = VENV_BIN / "httpx"
    if py_httpx.exists():
        os.environ["PENTEST_MCP_BIN_HTTPX"] = str(py_httpx)
        try:
            adapters._IDENTITY_CACHE.clear()
            ident = run(adapters.identify(adapters.ADAPTERS["httpx"]))
            check("Python httpx CLI (real, from the venv) refused as ProjectDiscovery httpx", ident["ok"] is False,
                  str(ident))
        finally:
            os.environ.pop("PENTEST_MCP_BIN_HTTPX", None)
            adapters._IDENTITY_CACHE.clear()
    else:
        skip("Python httpx impostor", "venv has no httpx CLI")


def test_real_ffuf():
    print("\n[B2 real ffuf against a 127.0.0.1 fixture]")
    if not shutil.which("ffuf"):
        skip("real ffuf", "ffuf not installed")
        return
    from tools import web
    import evidence
    with fixture() as F:
        base = f"http://127.0.0.1:{F.port}/"
        r = run(web.web_dir_scan(base, wordlist=str(F.words), tool="ffuf", auto_calibrate=False, observe=False))
        found = {x["url"].rstrip("/").rsplit("/", 1)[-1] for x in r.get("results") or []}
        check("web_dir_scan (real ffuf) finds the fixture paths", {"admin", "robots.txt"} <= found and
              "nope-404" not in found, json.dumps(r)[:500])
        check("wordlist identity recorded (id + sha256)", (r.get("wordlist") or {}).get("sha256"), str(r.get("wordlist")))
        check("raw output stored as evidence", bool(r.get("raw_evidence_id") or r.get("evidence_ids")
                                                   or r.get("artifact_ids")), str(list(r))[:300])
        r2 = run(web.web_dir_scan(base, wordlist=str(F.words), tool="ffuf", auto_calibrate=False, observe=False))
        check("identical scan served from cache", r2.get("cached") is True)
        F.words.write_text(F.words.read_text() + "index.html\n")
        r3 = run(web.web_dir_scan(base, wordlist=str(F.words), tool="ffuf", auto_calibrate=False, observe=False))
        check("changed wordlist content invalidates the cache", not r3.get("cached"))
        r4 = run(web.ffuf_fuzz(base + "FUZZ", str(F.words)))
        out = json.dumps(r4)
        cmd = (r4.get("result") or {}).get("cmd") or []
        check("ffuf_fuzz (real) ran non-interactively with comment stripping and a thread cap",
              r4.get("status") == "ran" and {"-ic", "-noninteractive", "-t"} <= set(cmd), str(cmd))
        set_config(load_config(mode="ctf", output_dir=str(F.tmp / "out"), rate_limit=5))
        r4b = run(web.ffuf_fuzz(base + "FUZZ", str(F.words)))
        cmd = (r4b.get("result") or {}).get("cmd") or []
        check("configured rate limit reaches real ffuf as -rate (leased share <= 5)",
              "-rate" in cmd and 1 <= int(cmd[cmd.index("-rate") + 1]) <= 5, str(cmd))
        set_config(load_config(mode="ctf", output_dir=str(F.tmp / "out")))
        check("ffuf_fuzz output contains a fixture hit", "robots.txt" in (r4.get("result") or {}).get("stdout", ""),
              out[:400])
        r5 = run(adapters.run("ffuf", [base + "FUZZ"], options={"wordlist": str(F.words)}))
        check("adapter_run('ffuf') delegates to the hardened ffuf_fuzz", r5.get("status") == "ran", json.dumps(r5)[:300])
        r6 = run(web.ffuf_fuzz(f"http://127.0.0.2:{F.port}/FUZZ", str(F.words)))
        check("out-of-scope target denied before ffuf runs", r6.get("status") == "denied", json.dumps(r6)[:300])
        r7 = run(web.ffuf_fuzz(base + "FUZZ", str(F.words), extra_args="-x http://127.0.0.1:9"))
        check("extra_args cannot override the proxy", r7.get("status") in ("error", "denied"), json.dumps(r7)[:200])
        tr = (sessionmod.engagement_dir(None) / "trace.ndjson")
        check("runs recorded in the execution trace", tr.exists() and "web_dir_scan" in tr.read_text())
        check("no finding was auto-verified", all(f["verification_status"] != "verified" for f in evidence.list_findings()))


def test_subfinder_never_runs_without_approval():
    print("\n[B3 subfinder (real) is third-party: approval gate, not executed here]")
    if not shutil.which("subfinder"):
        skip("subfinder", "not installed")
        return
    with fixture():
        r = run(adapters.run("subfinder", ["example.com"]))
        check("subfinder needs operator approval (gate.third_party_query); nothing executed",
              r["status"] == "approval_required" and r["executed"] is False, json.dumps(r)[:300])


def test_http_probe_impostor():
    print("\n[B4 v1 http_probe never runs the Python httpx CLI]")
    py_httpx = VENV_BIN / "httpx"
    if not py_httpx.exists() or not shutil.which("curl"):
        skip("http_probe impostor", "no venv httpx CLI or no curl")
        return
    from tools import web
    old = os.environ["PATH"]
    os.environ["PATH"] = f"{VENV_BIN}:{old}"
    try:
        with fixture() as F:
            adapters._IDENTITY_CACHE.clear()
            r = run(web.http_probe(f"http://127.0.0.1:{F.port}/"))
            check("httpx on PATH that fails the identity check -> curl fallback used (impostor never run)",
                  r.get("tool_used") == "curl" and "curl" in (r.get("dependency_message") or "")
                  and str(VENV_BIN) not in json.dumps((r.get("result") or {}).get("cmd")), json.dumps(r)[:400])
            check("probe still answered from the local fixture", "200" in json.dumps(r.get("result") or {}))
    finally:
        os.environ["PATH"] = old
        adapters._IDENTITY_CACHE.clear()


BURP_JAR = Path.home() / "Burpsuite-Professional" / "burpsuite_pro_v2026.jar"
MONTOYA = REPO / "integrations" / "burp-montoya" / "src"


def test_montoya_java():
    print("\n[B5 Montoya extension: compile, Java tests, Java->Python drop round trip]")
    import subprocess
    if not (shutil.which("javac") and shutil.which("java")):
        skip("Montoya extension", "no JDK on this host")
        return
    out = Path(tempfile.mkdtemp(prefix="v21lv-java-"))
    try:
        pure = [str(MONTOYA / "main/java/engramsec/burp" / f) for f in ("Redactor.java", "DropWriter.java",
                                                                       "DropFixture.java")]
        pure.append(str(MONTOYA / "test/java/engramsec/burp/ExtensionTests.java"))
        c = subprocess.run(["javac", "--release", "21", "-Xlint:all", "-Werror", "-d", str(out), *pure],
                           capture_output=True, text=True, timeout=300)
        check("Burp-independent classes compile with -Xlint:all -Werror", c.returncode == 0, c.stderr[-400:])
        t = subprocess.run(["java", "-cp", str(out), "engramsec.burp.ExtensionTests"], capture_output=True,
                           text=True, timeout=120)
        check("Java redactor/drop-writer tests pass", t.returncode == 0 and "FAIL=0" in t.stdout, t.stdout[-600:])
        if BURP_JAR.is_file():
            full = [str(x) for x in MONTOYA.rglob("*.java")]
            c2 = subprocess.run(["javac", "--release", "21", "-Xlint:all,-serial", "-Werror", "-implicit:none",
                                 "-Xprefer:newer", "-cp", str(BURP_JAR), "-d", str(out / "full"), *full],
                                capture_output=True, text=True, timeout=300)
            check("full extension compiles against the Montoya API in the local Burp jar (Burp not launched)",
                  c2.returncode == 0, c2.stderr[-400:])
        else:
            skip("compile against Montoya API", "no local Burp jar")
        with fixture() as F:
            import burp_bridge as bb
            drop = F.tmp / "drop"
            drop.mkdir(mode=0o700)
            reqf, rspf = F.tmp / "req.bin", F.tmp / "rsp.bin"
            reqf.write_bytes(b"POST /login?session=JSECRET1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Authorization: Basic SlNFQ1JFVDI=\r\nContent-Type: application/json\r\n\r\n"
                             b'{"user":"u","password":"JSECRET3"}')
            rspf.write_bytes(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=JSECRET4\r\n\r\nok")
            j = subprocess.run(["java", "-cp", str(out), "engramsec.burp.DropFixture", str(drop),
                                f"http://127.0.0.1:{F.port}/login?session=JSECRET1", "POST", str(reqf), str(rspf)],
                               capture_output=True, text=True, timeout=120)
            check("Java DropWriter produced a drop file + manifest", j.returncode == 0
                  and len(list(drop.glob("*.sha256"))) == 1, j.stderr[-300:])
            raw = "".join(x.read_text(errors="ignore") for x in drop.iterdir() if x.is_file())
            import base64 as b64
            decoded = "".join(b64.b64decode(v).decode("latin-1") for v in
                              __import__("re").findall(r'_b64":"([^"]*)"', raw))
            check("nothing secret written to disk by the Java side",
                  not any(x in raw + decoded for x in ("JSECRET1", "SlNFQ1JFVDI", "JSECRET3", "JSECRET4")))
            os.environ["PENTEST_MCP_BURP_DROP"] = str(drop)
            try:
                r = bb.import_drop()
            finally:
                os.environ.pop("PENTEST_MCP_BURP_DROP", None)
            check("Python import_drop accepts the Java-produced file (format + manifest agree)",
                  r["status"] == "ran" and r["imported"] == 1 and not r["rejected_files"], json.dumps(r)[:400])
    finally:
        shutil.rmtree(out, ignore_errors=True)


def main() -> int:
    try:
        for t in (test_wordlists_real_roots, test_wordlist_edge_cases, test_binary_identity, test_real_ffuf,
                  test_subfinder_never_runs_without_approval, test_http_probe_impostor, test_montoya_java):
            try:
                t()
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                check(f"{t.__name__} raised", False, repr(e))
    finally:
        shutil.rmtree(STATE, ignore_errors=True)
    print("=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
