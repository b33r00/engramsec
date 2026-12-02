#!/usr/bin/env python3
"""V2 Phase 2 — Wordlist Intelligence Manager (no pytest).

Fixture roots only (the host's real roots are replaced), plus the local web lab
on 127.0.0.1 with the real ffuf binary when installed. Covers: bounded
discovery, symlink escape / overlapping roots / broken links / unreadable /
binary / empty / unusual names, metadata (stable id, SHA-256, streamed entry
counts, license), deterministic profiles with reasons, explicit overrides,
refusal of credential/payload purposes, changed-file cache invalidation,
ffuf_fuzz policy hardening, and the explicit install workflow (mock transport).
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import httpx  # noqa: E402

import session as sessionmod  # noqa: E402
import wordlist_manager as wlm  # noqa: E402
from config import load_config, set_config  # noqa: E402
from tests import web_lab  # noqa: E402
from tools import web, webcore  # noqa: E402

PASS, FAIL, SKIP = [], [], []
LAB = web_lab.start()


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


SENTINEL = "zq-sentinel-entry-7731"


class fixture_roots:
    """Temp SESSIONS_DIR + fixture wordlist roots replacing the host defaults."""

    def __init__(self, engagement_target=None, mode="ctf"):
        self.target, self.mode = engagement_target, mode

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2wl-"))
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER, list(wlm.DEFAULT_ROOTS),
                      wlm.V1_DEFAULT_PATHS, os.environ.get("PENTEST_MCP_WORDLIST_ROOTS"))
        sessionmod.SESSIONS_DIR = self.tmp / "sessions"
        sessionmod.SESSIONS_DIR.mkdir()
        sessionmod.CURRENT_POINTER = sessionmod.SESSIONS_DIR / "_current.json"
        sessionmod.clear_pin()
        os.environ.pop("PENTEST_MCP_WORDLIST_ROOTS", None)
        r = self.tmp / "roots"
        self.seclists = r / "seclists"
        self.wordlists = r / "wordlists"
        self.outside = self.tmp / "outside"
        web_content = self.seclists / "Discovery" / "Web-Content"
        dns = self.seclists / "Discovery" / "DNS"
        for d in (web_content / "api", dns, self.seclists / "Passwords", self.seclists / "Fuzzing",
                  self.wordlists / "dirb", self.outside, web_content / "CMS"):
            d.mkdir(parents=True, exist_ok=True)
        (web_content / "common.txt").write_text(f"# comment line\n\nadmin\nbackup\n{SENTINEL}\nlogin\n")
        (web_content / "raft-medium-directories.txt").write_text("\n".join(f"d{i}" for i in range(9000)) + "\n")
        (web_content / "api" / "api-endpoints.txt").write_text("api\nv1\nusers\n")
        (web_content / "burp-parameter-names.txt").write_text("id\nq\npage\n")
        (web_content / "CMS" / "wordpress.fuzz.txt").write_text("wp-admin\nwp-login.php\nwp-content\n")
        (dns / "subdomains-top1million-5000.txt").write_text("www\nmail\ndev\n")
        (self.seclists / "Passwords" / "common-passwords.txt").write_text("123456\npassword\n")
        (self.seclists / "Fuzzing" / "xss-payloads.txt").write_text("<script>\n")
        (self.wordlists / "dirb" / "common.txt").write_text("index\nadmin\n")
        (self.wordlists / "dirb" / "empty.txt").write_text("# only a comment\n\n   \n")
        (self.wordlists / "dirb" / "binary.txt").write_bytes(b"abc\x00\x01\x02def\n")
        (self.wordlists / "dirb" / "odd name ünïcode.txt").write_text("alpha\nbeta\n")
        (self.wordlists / "dirb" / "not-a-list.json").write_text("{}")
        unread = self.wordlists / "dirb" / "unreadable.txt"
        unread.write_text("secret\n")
        unread.chmod(0)
        (self.outside / "escape.txt").write_text("outside-only\n")
        (self.wordlists / "escape-link.txt").symlink_to(self.outside / "escape.txt")
        (self.wordlists / "escape-dir").symlink_to(self.outside)
        (self.wordlists / "broken-link.txt").symlink_to(self.tmp / "does-not-exist.txt")
        (self.wordlists / "seclists").symlink_to(self.seclists)       # Kali-style overlap
        deep = self.wordlists
        for i in range(wlm.MAX_DEPTH + 2):
            deep = deep / f"lvl{i}"
        deep.mkdir(parents=True)
        (deep / "too-deep.txt").write_text("deep\n")
        wlm.DEFAULT_ROOTS[:] = [str(self.seclists), str(self.wordlists), str(self.wordlists / "seclists"),
                                str(self.tmp / "missing-root")]
        wlm.V1_DEFAULT_PATHS = [str(self.wordlists / "nope.txt"), str(self.wordlists / "dirb" / "common.txt")]
        set_config(load_config(mode=self.mode, output_dir=str(self.tmp / "out")))
        if self.target:
            sessionmod.session_start("wl-eng", self.target)
        return self

    def __exit__(self, *exc):
        (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER, roots, wlm.V1_DEFAULT_PATHS, envr) = self._orig
        wlm.DEFAULT_ROOTS[:] = roots
        if envr is not None:
            os.environ["PENTEST_MCP_WORDLIST_ROOTS"] = envr
        sessionmod.clear_pin()
        try:
            (self.wordlists / "dirb" / "unreadable.txt").chmod(0o600)
        except OSError:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


# ====================================================================== discovery


def test_discovery():
    print("\n[1 discovery: bounded, symlink-safe, deduplicated]")
    with fixture_roots() as fx:
        cat = wlm.scan(refresh=True)
        paths = {e["resolved"] for e in cat["entries"]}
        st = {s.get("path"): s.get("status") for s in cat["skipped"]}
        check("seclists common.txt catalogued", str(fx.seclists / "Discovery/Web-Content/common.txt") in paths)
        check("overlapping roots deduplicated by resolved path",
              len([e for e in cat["entries"] if e["resolved"].endswith("Web-Content/common.txt")]) == 1)
        check("symlinked overlapping root skipped as overlapping",
              any(s.get("status") == "overlapping_root" for s in cat["skipped"]), json.dumps(cat["skipped"][:5]))
        check("file symlink escaping the roots skipped", st.get(str(fx.wordlists / "escape-link.txt")) ==
              "symlink_escape", str(st))
        check("dir symlink escaping the roots skipped", st.get(str(fx.wordlists / "escape-dir")) == "symlink_escape")
        check("outside file never catalogued", str(fx.outside / "escape.txt") not in paths)
        check("broken symlink reported", st.get(str(fx.wordlists / "broken-link.txt")) == "broken_symlink")
        un = next((e for e in cat["entries"] if e["path"].endswith("unreadable.txt")), None)
        check("unreadable file recorded as unreadable (not crashed)",
              un is not None and un["status"] == "unreadable" or os.geteuid() == 0, str(un))
        b = next((e for e in cat["entries"] if e["path"].endswith("binary.txt")), {})
        check("binary file flagged binary", b.get("status") == "binary", str(b.get("status")))
        em = next((e for e in cat["entries"] if e["path"].endswith("empty.txt")), {})
        check("comment-only file flagged empty", em.get("status") == "empty", str(em.get("status")))
        odd = next((e for e in cat["entries"] if "ünïcode" in e["path"]), {})
        check("unusual filename handled", odd.get("entries") == 2, str(odd))
        check("non-wordlist extension ignored", not any(e["path"].endswith(".json") for e in cat["entries"]))
        check("depth limit respected", not any("too-deep" in e["path"] for e in cat["entries"]))
        roots = wlm.configured_roots()
        mr = next(r for r in roots if r["path"].endswith("missing-root"))
        check("missing root reported, not fatal", mr["exists"] is False)
        check("bundled root always present", any(r["origin"] == "bundled" for r in roots))
        raw = (sessionmod.SESSIONS_DIR / "_wordlists" / "catalog.json").read_text()
        check("catalog never stores wordlist contents", SENTINEL not in raw)
        check("session_list unaffected by the catalog dir", sessionmod.session_list() == [])


def test_metadata():
    print("\n[2 metadata: stable id, sha256, streamed counts, license, classification]")
    with fixture_roots() as fx:
        cat = wlm.scan(refresh=True)
        f = fx.seclists / "Discovery/Web-Content/common.txt"
        e = next(x for x in cat["entries"] if x["resolved"] == str(f))
        check("sha256 matches file bytes", e["sha256"] == hashlib.sha256(f.read_bytes()).hexdigest())
        check("entry count excludes comments/blank", e["entries"] == 4 and e["comments"] == 1 and e["blank"] == 1,
              str({k: e.get(k) for k in ("entries", "comments", "blank")}))
        check("license metadata for SecLists", e["license"] == "MIT" and e["collection"] == "seclists")
        check("format/encoding detected", e["format"] == "text" and e["encoding"] == "ascii")
        cat2 = wlm.scan(refresh=True)
        e2 = next(x for x in cat2["entries"] if x["resolved"] == str(f))
        check("stable id across rescans", e2["id"] == e["id"] and e2["deep"] == "cached")
        cls = {x["rel"].split("/")[-1]: x["primary"] for x in cat["entries"]}
        check("passwords classified credentials", cls.get("common-passwords.txt") == "credentials")
        check("xss list classified fuzzing_payloads", cls.get("xss-payloads.txt") == "fuzzing_payloads")
        check("dns list classified dns", cls.get("subdomains-top1million-5000.txt") == "dns")
        check("parameter list classified parameters", cls.get("burp-parameter-names.txt") == "parameters")
        big = fx.wordlists / "big.txt"
        with open(big, "w") as fh:
            for i in range(250_000):
                fh.write(f"w{i}\n")
        d = wlm.deep_inspect(big)
        check("streamed count of a large list", d["entries"] == 250_000)


def test_profiles():
    print("\n[3 deterministic profiles with reasons; overrides; refusals]")
    with fixture_roots() as fx:
        a = wlm.resolve(None, None, "web_content")
        check("default = v1.0.1 exact path order", a["status"] == "ok" and a["path"] ==
              str(fx.wordlists / "dirb/common.txt") and "v1.0.1" in a["why"][0], str(a))
        s1 = wlm.resolve(None, "small", "web_content")
        s2 = wlm.resolve(None, "small", "web_content")
        check("small picks seclists common.txt", s1["path"].endswith("Web-Content/common.txt"), str(s1))
        check("selection is deterministic", s1 == s2)
        check("selection explains why", s1["why"] and "rule small/web_content" in s1["why"][0])
        m = wlm.resolve(None, "medium", "web_content")
        check("medium picks raft-medium", m["path"].endswith("raft-medium-directories.txt"), str(m))
        api = wlm.resolve(None, "api", "web_content")
        check("api profile picks api list", api["path"].endswith("api/api-endpoints.txt"), str(api))
        dns = wlm.resolve(None, "small", "dns")
        check("dns purpose picks subdomain list", dns["path"].endswith("subdomains-top1million-5000.txt"))
        par = wlm.resolve(None, "small", "parameters")
        check("parameters purpose", par["path"].endswith("burp-parameter-names.txt"))
        wp = wlm.resolve(None, "technology:wordpress", "web_content")
        check("technology:wordpress rule", wp["status"] == "ok" and wp["path"].endswith("wordpress.fuzz.txt"),
              str(wp))
        bad = wlm.resolve(None, "technology:cobol", "web_content")
        check("unknown technology rejected", bad["status"] == "error")
        cr = wlm.resolve(None, "small", "credentials")
        check("credentials purpose refused", cr["status"] == "refused")
        fz = wlm.resolve(None, "small", "fuzzing_payloads")
        check("payload purpose refused", fz["status"] == "refused")
        cu = wlm.resolve(None, "custom", "web_content")
        check("custom without explicit list -> error", cu["status"] == "error")
        ex = wlm.resolve(str(fx.wordlists / "dirb/odd name ünïcode.txt"), "large", "web_content")
        check("explicit path overrides profile", ex["status"] == "ok" and "override" in ex["why"][0])
        byid = wlm.resolve(s1["id"])
        check("explicit wl- id resolves", byid["status"] == "ok" and byid["path"] == s1["path"])
        pw = wlm.resolve(str(fx.seclists / "Passwords/common-passwords.txt"))
        check("explicit credential-classified list warns", pw["status"] == "ok" and pw.get("warnings"))
        check("unknown id handled", wlm.resolve("wl-000000000000")["status"] == "unknown_id")
        sel = wlm.select(profile="small")
        check("select() never executes", sel["executed"] is False)


def test_explicit_validation():
    print("\n[4 explicit path validation: missing/empty/unreadable/binary/dir/broken/huge]")
    with fixture_roots() as fx:
        d = fx.wordlists / "dirb"
        check("missing", wlm.resolve(str(d / "nope.txt"))["status"] == "missing")
        check("empty (comments only)", wlm.resolve(str(d / "empty.txt"))["status"] == "empty")
        if os.geteuid() != 0:
            check("unreadable", wlm.resolve(str(d / "unreadable.txt"))["status"] == "unreadable")
        check("binary", wlm.resolve(str(d / "binary.txt"))["status"] == "binary")
        check("directory", wlm.resolve(str(d))["status"] == "not_regular")
        check("broken symlink", wlm.resolve(str(fx.wordlists / "broken-link.txt"))["status"] == "broken_symlink")
        old = wlm.MAX_SELECT_BYTES
        wlm.MAX_SELECT_BYTES = 10
        try:
            check("too large refused", wlm.resolve(str(fx.seclists / "Discovery/Web-Content/common.txt"))["status"]
                  == "too_large")
        finally:
            wlm.MAX_SELECT_BYTES = old
        mal = d / "malformed.txt"
        mal.write_bytes(b"good\r\n" + b"x" * (wlm.MAX_LINE + 5) + b"\n\xff\xfebad-utf8\nok\n")
        r = wlm.resolve(str(mal))
        check("malformed: overlong dropped, CRLF + invalid utf-8 tolerated", r["status"] == "ok" and r["entries"] == 3,
              str(r))
        out = fx.tmp / "san.txt"
        n = wlm.write_sanitized(str(mal), out)
        check("sanitized copy has no CR and no overlong line",
              n == 3 and b"\r" not in out.read_bytes() and all(len(x) <= wlm.MAX_LINE for x in out.read_text().split()))


def test_changed_file_and_cache():
    print("\n[5 changed wordlist invalidates cache; identity recorded in execution metadata]")
    if not shutil.which("ffuf"):
        return skip("cache identity (real ffuf)", "ffuf not installed")
    with fixture_roots(engagement_target="127.0.0.1") as fx:
        wl = fx.wordlists / "mine.txt"
        wl.write_text("# header\nindex.html\nadmin\n")
        LAB.clear()
        a = run(web.web_dir_scan(LAB.base + "/", wordlist=str(wl), tool="ffuf"))
        check("scan ran", a.get("status") == "ran", str(a.get("status")) + str(a.get("result"))[:200])
        meta = a.get("wordlist") or {}
        check("wordlist identity in result", meta.get("sha256") == hashlib.sha256(wl.read_bytes()).hexdigest()
              and meta.get("id", "").startswith("wl-"), str(meta))
        check("comment line never requested", not any("header" in r["path"] for r in LAB.log))
        b = run(web.web_dir_scan(LAB.base + "/", wordlist=str(wl), tool="ffuf"))
        check("identical run served from cache", b.get("cached") is True, str(b.get("cached")))
        wl.write_text("# header\nindex.html\nadmin\nbackup.zip\n")
        c = run(web.web_dir_scan(LAB.base + "/", wordlist=str(wl), tool="ffuf"))
        check("changed file -> NOT served from cache", not c.get("cached"), str(c.get("cached")))
        check("changed file -> new sha recorded", (c.get("wordlist") or {}).get("sha256") != meta.get("sha256"))
        d = run(web.web_dir_scan(LAB.base + "/", tool="ffuf"))
        check("default selection recorded with reason", (d.get("wordlist") or {}).get("profile") == "default"
              and d.get("wordlist_why"), str(d.get("wordlist")))
        import trace as tracemod
        ev = [e for e in tracemod.list_events() if e.get("tool") == "web_dir_scan" and e.get("kind") == "execution"]
        check("trace args carry wordlist id + resolved path",
              any((e.get("args") or {}).get("wordlist_id") for e in ev), json.dumps([e.get("args") for e in ev])[:300])


def test_scope_first():
    print("\n[6 wordlist selection never bypasses scope]")
    with fixture_roots(engagement_target="127.0.0.1") as fx:
        out = run(web.web_dir_scan("http://10.255.255.1/", wordlist_profile="small"))
        check("out-of-scope URL denied before any selection/scan", out.get("status") == "denied", str(out)[:200])
        f = run(web.ffuf_fuzz("http://10.255.255.1/FUZZ", wordlist_profile="small"))
        check("ffuf_fuzz out-of-scope denied", f.get("status") == "denied")


def test_ffuf_policy():
    print("\n[7 ffuf_fuzz hardening]")
    with fixture_roots(engagement_target="127.0.0.1") as fx:
        u = LAB.base + "/FUZZ"
        r = run(web.ffuf_fuzz("http://FUZZ.127.0.0.1/"))
        check("FUZZ in host denied", r.get("status") == "denied")
        r = run(web.ffuf_fuzz(LAB.base + "/"))
        check("missing FUZZ -> error", r.get("status") == "error")
        for flags in ("-w /etc/passwd", "-x http://127.0.0.1:8080", "-input-cmd 'id'", "-o /tmp/x.json",
                      "-rate 9999", "-t 500", "-request req.txt", "-u http://evil/FUZZ"):
            r = run(web.ffuf_fuzz(u, extra_args=flags))
            check(f"extra_args {flags.split()[0]} denied", r.get("status") == "denied", str(r.get("reason")))
        r = run(web.ffuf_fuzz(u, extra_args="-H 'Host: FUZZ.lab'"))
        check("Host header fuzzing denied", r.get("status") == "denied")
        r = run(web.ffuf_fuzz(u, extra_args="-X POST -d a=1"))
        check("POST body without approval denied", r.get("status") == "denied")
        r = run(web.ffuf_fuzz(u, extra_args="-X HEAD -mc 200"))
        check("safe method allowed past the arg policy", r.get("status") != "denied" or "ffuf" not in
              str(r.get("reason")), str(r.get("reason")))
        r = run(web.ffuf_fuzz(u, wordlist_purpose="credentials", wordlist_profile="small"))
        check("credential wordlist purpose refused", r.get("status") == "no_wordlist")
        if not shutil.which("ffuf"):
            return skip("ffuf_fuzz real run", "ffuf not installed")
        wl = fx.wordlists / "fz.txt"
        wl.write_text("# Minimal comment\n\nindex.html\nadmin\n")
        LAB.clear()
        r = run(web.ffuf_fuzz(u, wordlist=str(wl), extra_args="-mc 200"))
        check("ffuf_fuzz ran", r.get("status") == "ran", str(r.get("result"))[:300])
        paths = [x["path"] for x in LAB.log]
        check("ffuf_fuzz never requests comment lines", not any("Minimal" in p or "#" in p or "%23" in p
                                                              for p in paths), str(paths))
        check("ffuf_fuzz records wordlist identity", (r.get("wordlist") or {}).get("sha256") ==
              hashlib.sha256(wl.read_bytes()).hexdigest())
        cmd = (r.get("result") or {}).get("cmd") or []
        check("ffuf_fuzz uses a sanitized copy, not the original path", str(wl) not in cmd, str(cmd))
        sv = load_config(mode="ctf", output_dir=str(fx.tmp / "out"))
        set_config(sv.with_overrides(rate_limit=5))
        r = run(web.ffuf_fuzz(u, wordlist=str(wl)))
        cmd = (r.get("result") or {}).get("cmd") or []
        check("rate budget applied to ffuf_fuzz (-rate)", "-rate" in cmd, str(cmd))


def _tar_bytes(members: dict, evil: bool = False) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if evil:
            ti = tarfile.TarInfo("../../escape.txt")
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
    return bio.getvalue()


def test_install():
    print("\n[8 explicit install workflow (mock transport, no network)]")
    tmp = Path(tempfile.mkdtemp(prefix="v2inst-"))
    try:
        good = _tar_bytes({"SecLists-abc/Discovery/Web-Content/common.txt": b"admin\n"})
        sha = hashlib.sha256(good).hexdigest()
        calls = []

        def handler(req):
            calls.append(str(req.url))
            return httpx.Response(200, content=good)
        t = httpx.MockTransport(handler)
        ref = "a" * 40
        check("refuses unpinned ref", wlm.install_collection("seclists", "main", sha, str(tmp), transport=t)
              ["status"] == "error")
        check("refuses without sha256", wlm.install_collection("seclists", ref, "", str(tmp), transport=t)
              ["status"] == "error")
        check("no download attempted on refusal", calls == [])
        bad = wlm.install_collection("seclists", ref, "0" * 64, str(tmp), transport=t)
        check("checksum mismatch -> nothing installed", bad["status"] == "checksum_mismatch" and
              not (tmp / f"seclists-{ref}").exists() and not any(p.name.startswith(".") for p in tmp.iterdir()))
        ok = wlm.install_collection("seclists", ref, sha, str(tmp), transport=t)
        dest = tmp / f"seclists-{ref}"
        check("verified install lands atomically", ok["status"] == "ok" and
              (dest / "Discovery/Web-Content/common.txt").read_text() == "admin\n", str(ok))
        meta = json.loads((dest / ".engramsec-collection.json").read_text())
        check("origin, license, ref and checksum recorded", meta["sha256"] == sha and meta["license"] == "MIT"
              and meta["ref"] == ref)
        again = wlm.install_collection("seclists", ref, sha, str(tmp), transport=t)
        check("existing collection never overwritten", again["status"] == "exists")
        evil = _tar_bytes({"x/a.txt": b"a\n"}, evil=True)
        ev = wlm.install_collection("seclists", "b" * 40, hashlib.sha256(evil).hexdigest(), str(tmp),
                                    transport=httpx.MockTransport(lambda r: httpx.Response(200, content=evil)))
        check("path-traversal archive refused", ev["status"] == "error" and not (tmp.parent / "escape.txt").exists())
        e404 = wlm.install_collection("seclists", "c" * 40, sha, str(tmp),
                                      transport=httpx.MockTransport(lambda r: httpx.Response(404)))
        check("HTTP error handled", e404["status"] == "error")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_roots_admin():
    print("\n[9 operator roots]")
    with fixture_roots() as fx:
        r = wlm.add_root(str(fx.outside))
        check("explicit root added", r["status"] == "ok")
        cat = wlm.scan(refresh=True)
        check("explicitly added root legitimises its files",
              any(e["resolved"] == str(fx.outside / "escape.txt") for e in cat["entries"]))
        check("relative root refused", wlm.add_root("relative/dir")["status"] == "error")
        check("filesystem root refused", wlm.add_root("/")["status"] == "error")
        check("remove root", wlm.remove_root(str(fx.outside))["status"] == "ok")
        os.environ["PENTEST_MCP_WORDLIST_ROOTS"] = str(fx.outside)
        check("env root honoured", any(r["origin"] == "env" for r in wlm.configured_roots()))
        os.environ.pop("PENTEST_MCP_WORDLIST_ROOTS", None)


def test_server_surface():
    print("\n[10 MCP surface]")
    import server
    names = set(server.mcp._tool_manager._tools) if hasattr(server.mcp, "_tool_manager") else set()
    if not names:
        try:
            names = {t.name for t in asyncio.run(server.mcp.list_tools())}
        except Exception:  # noqa: BLE001
            names = set()
    check("wordlist_catalog registered", "wordlist_catalog" in names, str(sorted(names))[:200])
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    check("install is an explicit action of wordlist_catalog (no separate tool)",
          "wordlist_install" not in names and "install" in tools["wordlist_catalog"].input_schema["properties"])


def main() -> int:
    for t in (test_discovery, test_metadata, test_profiles, test_explicit_validation, test_changed_file_and_cache,
              test_scope_first, test_ffuf_policy, test_install, test_roots_admin, test_server_surface):
        try:
            t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised", False, repr(e))
    web_lab.stop()
    print("=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
