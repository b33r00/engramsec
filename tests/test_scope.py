#!/usr/bin/env python3
"""Scope-file policy tests (core architecture §2): boundary cases, persistence,
integration with every tool family, concurrent engagements. No pytest."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import scope as S
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, set_config

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def run(c):
    return asyncio.run(c)


def policy(yaml_text: str) -> S.ScopePolicy:
    import yaml
    pol, _ = S.parse_document(yaml.safe_load(textwrap.dedent(yaml_text)))
    return pol


def allowed(pol, target, port=None, method=None):
    return pol.check(target, port, method).allowed


def status(pol, target, port=None):
    return pol.check(target, port).status


class engagement:
    """Isolated store; bugbounty engagement created from a scope file."""
    def __init__(self, scope_yaml=None, mode="bugbounty", name="scp", target="127.0.0.1", inline=None):
        self.scope_yaml, self.mode, self.name, self.target, self.inline = scope_yaml, mode, name, target, inline

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="scope-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))
        self.file = None
        if self.scope_yaml is not None:
            self.file = Path(self.tmp) / "scope.yaml"
            self.file.write_text(textwrap.dedent(self.scope_yaml))
        self.start = sessionmod.session_start(self.name, self.target, scope=self.inline,
                                              scope_file=str(self.file) if self.file else None)
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


# ====================================================================== matcher boundaries


def test_wildcards_and_root():
    print("\n[wildcard label boundaries & root domains]")
    p = policy("""
      in_scope: ["*.example.com", "exact.org"]
    """)
    for t, exp in [("a.example.com", True), ("a.b.c.example.com", True), ("A.EXAMPLE.COM.", True),
                   ("example.com", False), ("evilexample.com", False), ("example.com.evil.net", False),
                   ("aexample.com", False), ("xexample.com", False), ("example.co", False),
                   ("exact.org", True), ("www.exact.org", False), ("notexact.org", False),
                   ("https://a.example.com/x", True), ("https://example.com/x", False)]:
        check(f"*.example.com/exact.org vs {t!r} -> {exp}", allowed(p, t) == exp)
    idn = policy('in_scope: ["*.bücher.example"]')
    check("IDN wildcard normalized (punycode)", allowed(idn, "shop.xn--bcher-kva.example") and allowed(idn, "shop.bücher.example"))
    for bad in ["ex*ample.com", "*example.com", "*.com", "a.*.example.com", "*", "**.example.com", "*.example.com*"]:
        try:
            policy(f'in_scope: ["{bad}"]')
            check(f"invalid wildcard {bad!r} rejected", False)
        except S.ScopeError:
            check(f"invalid wildcard {bad!r} rejected", True)


def test_url_paths():
    print("\n[URL path boundaries / prefix confusion / traversal]")
    p = policy("""
      in_scope: ["https://app.example.com/api/"]
    """)
    base = "https://app.example.com"
    cases = [("/api", True), ("/api/", True), ("/api/v1/users", True), ("/api?x=/../admin", True),
             ("//api//v1", True), ("/apiv2", False), ("/api-internal", False), ("/ap", False), ("/", False),
             ("/API/v1", False), ("/api/../admin", False), ("/api/%2e%2e/admin", False),
             ("/api/%252e%252e/admin", False), ("/api/..%2fadmin", False), ("/api\\..\\admin", False),
             ("/api/./v1", True), ("/api/v1/../v2", True), ("/api/v1/../../admin", False),
             ("/api;jsessionid=1/../admin", False)]
    for path, exp in cases:
        check(f"URL scope /api vs {path!r} -> {exp}", allowed(p, base + path) == exp)
    check("other scheme denied", not allowed(p, "http://app.example.com/api/x"))
    check("other port denied", not allowed(p, "https://app.example.com:8443/api/x"))
    check("look-alike host denied", not allowed(p, "https://app.example.com.evil.net/api/x"))
    d = p.check("app.example.com")
    check("host-level op on URL-only scope denied with explanation", not d.allowed and "URL paths" in d.reason)
    for trick in ["http://app.example.com@evil.com/api/", "https://evil.com\\@app.example.com/api/",
                  "https://app.example.com /api/", "https://user:pw@app.example.com/api/"]:
        check(f"authority trick refused: {trick!r}", not allowed(p, trick))
    p2 = policy('in_scope: ["https://app.example.com/api"]')
    check("prefix without trailing slash has same semantics", allowed(p2, base + "/api/x") and not allowed(p2, base + "/apix"))


def test_exclusions():
    print("\n[exclusion precedence]")
    p = policy("""
      in_scope:
        - "*.example.com"
        - example.com
        - 10.0.0.0/24
        - "https://app.example.com/"
      out_of_scope:
        - admin.example.com
        - "*.internal.example.com"
        - https://app.example.com/api/payments
        - 10.0.0.5
        - {target: 10.0.0.9, ports: [22]}
    """)
    for t, exp in [("admin.example.com", "excluded"), ("https://admin.example.com/", "excluded"),
                   ("x.admin.example.com", "in_scope"), ("a.internal.example.com", "excluded"),
                   ("b.a.internal.example.com", "excluded"), ("internal.example.com", "in_scope"),
                   ("https://app.example.com/api/payments", "excluded"),
                   ("https://app.example.com/api/payments/42", "excluded"),
                   ("https://app.example.com/api/Payments", "excluded"),
                   ("https://app.example.com/api/payments;x=1", "excluded"),
                   ("https://app.example.com/api/%70ayments", "excluded"),
                   ("https://app.example.com/api/v1/../payments", "excluded"),
                   ("http://app.example.com/api/payments", "excluded"),
                   ("https://app.example.com/api/paymentsX", "in_scope"),
                   ("https://app.example.com/api/orders", "in_scope"),
                   ("10.0.0.5", "excluded"), ("http://10.0.0.5:8080/", "excluded"), ("10.0.0.6", "in_scope"),
                   ("10.0.0.0/24", "excluded"), ("10.0.0.8/30", "in_scope"), ("10.0.0.0/23", "excluded"),
                   ("10.0.2.0/24", "out_of_scope")]:
        check(f"{t!r} -> {exp}", status(p, t) == exp, status(p, t))
    check("port-specific exclusion: 10.0.0.9:22 excluded", status(p, "10.0.0.9", 22) == "excluded")
    check("port-specific exclusion: 10.0.0.9:80 allowed", status(p, "10.0.0.9", 80) == "in_scope")
    d = p.check("10.0.0.9")
    check("host-level check reports excluded ports", d.allowed and d.excluded_ports == [22])
    check("path exclusions mark host path-restricted", p.check("app.example.com").path_restricted)


def test_ports_schemes_ips():
    print("\n[ports, schemes (independent), IPv4/IPv6/CIDR]")
    p = policy("""
      in_scope:
        - {target: shop.example.com, ports: [443, 8443]}
        - {target: secure.example.com, schemes: [https]}
        - "192.0.2.10:8080"
        - 10.1.0.0/16
        - "2001:db8::/48"
        - "[2001:db8:ffff::7]:443"
    """)
    for t, port, exp in [("https://shop.example.com/", None, True), ("http://shop.example.com/", None, False),
                         ("https://shop.example.com:8443/", None, True), ("https://shop.example.com:9443/", None, False),
                         ("shop.example.com", 22, False), ("shop.example.com", 443, True),
                         ("https://secure.example.com/", None, True), ("http://secure.example.com:443/", None, False),
                         ("https://secure.example.com:80/", None, True),
                         ("192.0.2.10", 8080, True), ("192.0.2.10", 80, False), ("http://192.0.2.10:8080/", None, True),
                         ("10.1.200.3", None, True), ("10.2.0.1", None, False),
                         ("2001:db8::1", None, True), ("2001:0db8:0000:0000::1", None, True),
                         ("http://[2001:db8::1]:8080/", None, True), ("2001:db9::1", None, False),
                         ("::ffff:10.1.0.7", None, True), ("[2001:db8:ffff::7]", 443, True),
                         ("2001:db8:ffff::7", 22, False)]:
        check(f"{t!r} port={port} -> {exp}", allowed(p, t, port) == exp, p.check(t, port).reason)
    check("host-level check returns port restriction", p.check("shop.example.com").ports == [443, 8443])
    for bad in ['in_scope: [{target: a.example.com, ports: [70000]}]', 'in_scope: ["ftp://a.example.com/"]',
                'in_scope: ["10.0.0.0/33"]', 'in_scope: [{target: a.example.com, schemes: [gopher]}]',
                'in_scope: [{url: "http://a.example.com/", schemes: [https]}]']:
        try:
            policy(bad)
            check(f"rejected: {bad}", False)
        except S.ScopeError:
            check(f"rejected: {bad}", True)


def test_restrictions():
    print("\n[per-target restrictions, rate limits, methods]")
    p = policy("""
      defaults: {rate_limit: 10, max_concurrency: 8, restrictions: {methods: [GET, HEAD, OPTIONS]}}
      in_scope:
        - "*.example.com"
        - {target: api.example.com, rate_limit: 2, max_concurrency: 1,
           restrictions: {methods: [GET], forbid_tools: [web_dir_scan, ffuf], allow_state_change: false}}
    """)
    d = p.check("https://api.example.com/v1")
    check("most restrictive rate/concurrency wins", d.rate_limit == 2 and d.max_concurrency == 1)
    check("methods intersected", d.restrictions["methods"] == ["GET"])
    check("forbidden tools recorded", set(d.restrictions["forbid_tools"]) == {"web_dir_scan", "ffuf"})
    check("method outside allowed list denied", not allowed(p, "https://api.example.com/v1", method="HEAD"))
    check("defaults apply elsewhere", p.check("https://www.example.com/").rate_limit == 10
          and allowed(p, "https://www.example.com/", method="HEAD") and not allowed(p, "https://www.example.com/", method="POST"))


def test_malformed():
    print("\n[missing / malformed scope]")
    bads = {"not a mapping": "- a\n- b\n", "unknown top-level key": "in_scope: [a.com]\nfoo: 1\n",
            "unknown entry key": "in_scope: [{target: a.com, bogus: 1}]\n", "empty in_scope": "in_scope: []\n",
            "two target keys": "in_scope: [{target: a.com, url: 'http://a.com/'}]\n",
            "invalid hostname": "in_scope: ['exa mple.com']\n", "bad yaml": "in_scope: [a.com\n"}
    for name, text in bads.items():
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "s.yaml"
            f.write_text(text)
            r = S.scope_validate(str(f))
            check(f"validate rejects: {name}", r.get("valid") is False and r.get("errors"))
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "s.yaml"
        f.write_text("in_scope: ['ok.example.com', 'bad host', '10.0.0.0/99', {target: x.com, ports: [0]}]\n")
        r = S.scope_validate(str(f))
        check("all errors reported at once", len(r["errors"]) == 3, str(r["errors"]))
    with engagement(None, inline=None) as e:
        check("bugbounty without any scope: session refused", e.start["status"] == "error")
        check("bugbounty without scope fails closed", not get_config().scope_check("example.com").allowed)
    with engagement("in_scope: [a.com\n") as e:
        check("invalid scope file -> session refused (fail-closed)", e.start["status"] == "error" and e.start["errors"])
        check("nothing authorized after a rejected file", not get_config().scope_check("a.com").allowed)


# ====================================================================== persistence & integrity


SCOPE_A = """
program: Program A
defaults: {rate_limit: 20}
in_scope:
  - a.example.com
  - "*.a.example.com"
out_of_scope:
  - secret.a.example.com
"""


def test_persistence():
    print("\n[persistence: original, SHA-256, normalized, history, integrity]")
    with engagement(SCOPE_A, target="a.example.com") as e:
        check("session started from scope file", e.start["status"] == "started" and e.start["scope_file"])
        info = e.start["scope_file"]
        orig = Path(info["original_path"])
        raw = e.file.read_bytes()
        check("original preserved byte-for-byte", orig.read_bytes() == raw)
        check("SHA-256 of original recorded", info["sha256"] == hashlib.sha256(raw).hexdigest())
        check("original is read-only", not (orig.stat().st_mode & stat.S_IWUSR))
        norm = json.loads(Path(info["normalized_path"]).read_text())
        check("normalized scope stored separately", norm["schema"] == S.SCHEMA and norm["sha256"] == info["sha256"]
              and norm["engagement"] == "scp" and len(norm["in_scope"]) == 2)
        vals = (orig.parent / "validations.ndjson")
        check("history recorded", (orig.parent / "history.ndjson").exists())
        e.file.write_text(SCOPE_A.replace("a.example.com", "zzz.example.com"))
        check("later edits to the source file do not change the engagement",
              get_config().scope_check("a.example.com").allowed and not get_config().scope_check("zzz.example.com").allowed)
        r = S.scope_validate(str(e.file))
        check("validation results persisted", r["valid"] and vals.exists() and len(vals.read_text().splitlines()) >= 1)
        r2 = sessionmod.session_start("scp", "a.example.com", scope_file=str(e.file))
        hist = (orig.parent / "history.ndjson").read_text().splitlines()
        check("re-import: new version active, both originals kept, 2 history entries",
              get_config().scope_check("zzz.example.com").allowed and len(hist) == 2
              and len(list(orig.parent.glob("original-*"))) == 2)
        new_orig = Path(r2["scope_file"]["original_path"])
        os.chmod(new_orig, 0o644)
        new_orig.write_text("in_scope: ['*.']\n")
        d = get_config().scope_check("zzz.example.com")
        check("tampered original -> integrity failure, fail-closed", not d.allowed and "integrity" in d.reason)
        check("scope_summary reports integrity failure", S.scope_summary()["integrity_ok"] is False)


# ====================================================================== tool integration


def test_web_integration():
    print("\n[web tools under the scope file (local lab)]")
    from tests import web_lab
    from tools import web, web_surface as ws, webcore
    from tools.scope_proxy import ScopeProxy
    import httpx
    lab = web_lab.start()
    base = lab.base
    scope_yaml = f"""
      defaults: {{restrictions: {{methods: [GET, HEAD, OPTIONS]}}}}
      in_scope:
        - "{base}/"
      out_of_scope:
        - "{base}/admin"
    """
    try:
        with engagement(scope_yaml) as e:
            lab.clear()
            r = run(webcore.fetch(base + "/about"))
            check("in-scope URL fetched", r["status"] == "ok" and r["status_code"] == 200)
            r = run(webcore.fetch(base + "/admin/"))
            check("excluded path denied before any request", r["status"] == "denied" and
                  not any(x["path"].startswith("/admin") for x in lab.log))
            r = run(webcore.fetch(base + "/redirect-in"))
            check("redirect into excluded path blocked (revalidated per hop)",
                  r.get("redirect_blocked") and not any(x["path"].startswith("/admin") for x in lab.log))
            r = run(webcore.fetch(base + "/redirect-out"))
            check("redirect to another host blocked", bool(r.get("redirect_blocked")))
            r = run(webcore.fetch(base + "/echo", method="POST", approve_state_change=True))
            check("scope method restriction beats explicit approval", r["status"] == "denied" and "method" in r["denied_reason"])
            check("host-level check of URL-scoped host refused", not get_config().scope_check("127.0.0.1").allowed)
            wl = Path(e.tmp) / "wl.txt"
            wl.write_text("admin\nabout\nbackup.zip\n../admin\n%2e%2e/x\n")
            lab.clear()
            d = run(web.web_dir_scan(base, wordlist=str(wl), tool="ffuf", auto_calibrate=False))
            check("dir scan: wordlist filtered against path rules", d["status"] == "ran" and d["scope_filtered_words"] == 3,
                  str(d.get("scope_filtered_words")))
            check("dir scan never touched the excluded path", not any(x["path"].startswith("/admin") for x in lab.log))
            rec = run(web.web_dir_scan(base, wordlist=str(wl), tool="ffuf", recursion_depth=1, force=True))
            check("recursion refused on path-restricted host", rec["status"] == "denied")
            lab.clear()
            sm = run(ws.sitemap_build(base, depth=1, max_pages=10))
            check("crawler respects path exclusion", sm["status"] == "ran" and not any(x["path"].startswith("/admin")
                                                                                      for x in lab.log))

            async def proxied():
                async with ScopeProxy() as px:
                    async with httpx.AsyncClient(proxy=px.url, timeout=10) as c:
                        try:
                            a = await c.get(base + "/about")
                            b = await c.get(base + "/admin/")
                        except httpx.HTTPError:  # diagnostics only; the failure still propagates
                            print("    proxy log:", json.dumps(px.log, default=str)[:1500])
                            raise
                    conn_hdr = a.headers.get("connection")
                    lost = 0
                    for _ in range(25):  # keep-alive clients must never race the proxy's close
                        async with httpx.AsyncClient(proxy=px.url, timeout=10) as c2:
                            try:
                                await c2.get(base + "/about")
                                await c2.get(base + "/products")
                            except httpx.HTTPError:
                                lost += 1
                    proxied.extra = (conn_hdr, lost)
                    rr, ww = await asyncio.open_connection("127.0.0.1", px.port)
                    ww.write(f"CONNECT 127.0.0.1:{lab.port} HTTP/1.1\r\n\r\n".encode())
                    await ww.drain()
                    line = await rr.readline()
                    ww.close()
                    return a.status_code, b.status_code, line
            a, b, line = run(proxied())
            check("scope proxy: allowed path relayed, excluded path 403", a == 200 and b == 403)
            check("scope proxy: CONNECT refused for path-restricted host", b"403" in line)
            conn_hdr, lost = proxied.extra
            check("scope proxy: one-shot connections announced (Connection: close)", conn_hdr == "close", str(conn_hdr))
            check("scope proxy: no keep-alive race (25 clients x 2 requests)", lost == 0, f"lost={lost}")
        with engagement(scope_yaml.replace('"' + base + '/admin"', '"https://unrelated.example.com/"')
                        .replace(f'"{base}/"', "{target: 127.0.0.1, restrictions: {forbid_tools: [ffuf]}}")) as e:
            wl = Path(e.tmp) / "wl.txt"
            wl.write_text("about\n")
            d = run(web.web_dir_scan(base, wordlist=str(wl), tool="ffuf", auto_calibrate=False))
            check("per-target forbidden tool enforced by the runner", d["status"] == "denied" and "forbidden" in d["reason"])
        with engagement(f"""
          in_scope:
            - {{target: 127.0.0.1, rate_limit: 4}}
        """) as e:
            lab.clear()
            webcore.LIMITER.reset_stats()

            async def burst():
                return await asyncio.gather(*[webcore.fetch(base + "/about", store=False) for _ in range(6)])
            t0 = time.monotonic()
            run(burst())
            dt = time.monotonic() - t0
            check("per-target rate limit paces native requests (6 req @ 4/s)", dt >= 1.2, f"{dt:.2f}s")
            fl = run(web.web_dir_scan(base, tool="ffuf", mode="ext", base_name="index", extensions="php",
                                      auto_calibrate=False))
            cmd = fl["result"]["cmd"]
            check("per-target rate limit caps the external scanner", "-rate" in cmd and int(cmd[cmd.index("-rate") + 1]) <= 4,
                  str(cmd))
        with engagement(f"""
          in_scope: ["*.example.org"]
          out_of_scope: ["{base}/admin"]
        """, mode="ctf") as e:
            r0 = run(webcore.fetch(base + "/about"))
            check("CTF + scope file: target outside the file is denied (v1.0.1 enforced)", r0["status"] == "denied")
        with engagement(f"""
          in_scope: ["127.0.0.1"]
          out_of_scope: ["{base}/admin"]
        """, mode="ctf") as e:
            r1 = run(webcore.fetch(base + "/about"))
            r2 = run(webcore.fetch(base + "/admin/"))
            check("CTF + scope file: exclusions still enforced", r1["status"] == "ok" and r2["status"] == "denied")
    finally:
        web_lab.stop()


def test_cname_and_dns():
    print("\n[CNAME destinations & DNS gates]")
    from tools import webcore, dns as dnsmod
    state = {"app.example.com": ["app.example.com.cdn.vendor.net"], "ok.example.com": ["edge.example.com"]}

    async def fake(host):
        return state.get(host, [])
    webcore.CNAME_RESOLVER = fake
    try:
        with engagement("""
          in_scope: ["*.example.com", "example.net"]
          out_of_scope: ["blocked.example.com"]
        """, target="ok.example.com"):
            check("CNAME to out-of-scope vendor refused", run(webcore.cname_gate("https://app.example.com/")) is not None)
            check("CNAME destination itself never authorized", not get_config().scope_check("app.example.com.cdn.vendor.net").allowed)
            check("CNAME within scope allowed", run(webcore.cname_gate("https://ok.example.com/")) is None)
            state["ok.example.com"] = ["blocked.example.com"]
            check("CNAME change to an excluded name refused (no stale authorization)",
                  run(webcore.cname_gate("https://ok.example.com/")) is not None)
            state["ok.example.com"] = ["ok.example.com.attacker.io"]
            check("CNAME change to an outside name refused", run(webcore.cname_gate("https://ok.example.com/")) is not None)
            check("passive subdomain enum allowed for wildcard base", dnsmod._scope_gate("example.com", allow_wildcard_base=True) is None)
            check("apex not implicitly authorized for active DNS", dnsmod._scope_gate("example.com") is not None)
            check("excluded name denied for DNS", dnsmod._scope_gate("blocked.example.com") is not None)
            r = run(dnsmod.dns_lookup("blocked.example.com"))
            check("dns_lookup on excluded name denied + traced", r["status"] == "denied"
                  and tracemod.list_events(tool="dns_lookup")[-1]["status"] == "denied")
    finally:
        webcore.CNAME_RESOLVER = None


def test_service_and_nmap_integration():
    print("\n[P7 services, nmap and runner under port rules]")
    from tests.service_lab import Lab
    from tools import recon
    from tools.services import ftp, rdp, ssh
    lab = Lab()
    lab.start_emulators()
    try:
        fp, rp = lab.ports["ftp"], lab.ports["rdp_nla"]
        with engagement(f"""
          in_scope:
            - {{target: 127.0.0.1, ports: [{fp}, 22, 80]}}
          out_of_scope:
            - {{target: 127.0.0.1, ports: [22]}}
        """):
            r = run(ftp.ftp_enum("127.0.0.1", fp))
            check("service on allowed port enumerated", r["status"] == "ran" and r.get("reachable"))
            r = run(rdp.rdp_enum("127.0.0.1", rp))
            check("service on non-listed port denied", r["status"] == "denied" and not lab.log.get("rdp_nla"))
            r = run(ssh.ssh_enum("127.0.0.1", 22))
            check("excluded port denied (exclusion wins over ports list)", r["status"] == "denied" and "excluded" in r["reason"])
            if shutil.which("nmap"):
                r = run(recon.nmap_scan("127.0.0.1", ports="-p-", extra_args="-sT"))
                check("nmap full-range scan refused on port-restricted target", r["status"] == "denied" and "restricted" in r["reason"])
                r = run(recon.nmap_scan("127.0.0.1", ports=f"-p{fp},80", extra_args="-sT"))
                cmd = r["result"]["cmd"]
                check("nmap allowed ports run with excluded ports skipped", r["status"] == "ran" and "--exclude-ports" in cmd
                      and "22" in cmd[cmd.index("--exclude-ports") + 1], str(cmd))
            from tools.runner import run_command
            d = run(run_command(["echo", "10.9.9.9"], target="127.0.0.1"))
            check("runner: stray out-of-scope IP in command denied", d.get("denied"))
    finally:
        lab.stop()


# ====================================================================== concurrency / isolation


SCOPE_B = """
in_scope:
  - b.example.com
"""


def test_engagement_isolation():
    print("\n[concurrent engagements never share scope]")
    tmp = tempfile.mkdtemp(prefix="scope-iso-")
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = Path(tmp), Path(tmp) / "_current.json"
    sessionmod.clear_pin()
    try:
        fa, fb = Path(tmp) / "a.yaml", Path(tmp) / "b.yaml"
        fa.write_text(SCOPE_A)
        fb.write_text(SCOPE_B)
        set_config(load_config(mode="bugbounty", output_dir=tmp + "/out"))
        sessionmod.session_start("eng-a", "a.example.com", scope_file=str(fa))
        ca = get_config().scope_check
        check("A: own scope", ca("x.a.example.com").allowed and not ca("b.example.com").allowed)
        sessionmod.session_start("eng-b", "b.example.com", scope_file=str(fb))
        cb = get_config().scope_check
        check("switch to B: B's scope only", cb("b.example.com").allowed and not cb("x.a.example.com").allowed)
        sessionmod.session_start("eng-a", "a.example.com")
        check("back to A (resume, no file passed): A's file scope restored",
              get_config().scope_check("x.a.example.com").allowed and not get_config().scope_check("b.example.com").allowed)
        sessionmod.session_start("inline-1", "10.0.0.1", scope=["10.0.0.0/24"])
        r = sessionmod.session_start("inline-2", "10.0.0.2")
        check("inline scope never inherited by another engagement", r["status"] == "error")
        # copied normalized.json from another engagement -> fail closed
        dst = Path(tmp) / "eng-c" / "scope"
        dst.mkdir(parents=True)
        shutil.copy(Path(tmp) / "eng-a" / "scope" / "normalized.json", dst / "normalized.json")
        sessionmod.set_current_engagement("eng-c")
        d = get_config().scope_check("x.a.example.com")
        check("scope copied from another engagement is rejected", not d.allowed and "another engagement" in d.reason)
        # cross-process: P1 pinned to A keeps A's scope after P2 switches the shared pointer to B
        sessionmod.session_start("eng-a", "a.example.com")
        ready, go = Path(tmp) / "ready", Path(tmp) / "go"
        code = textwrap.dedent(f"""
            import sys, json, time, os
            sys.path.insert(0, {str(REPO)!r})
            os.environ["PENTEST_MCP_SESSIONS_DIR"] = {tmp!r}
            from config import load_config, set_config, get_config
            set_config(load_config(mode="bugbounty", output_dir={tmp!r} + "/out"))
            import session as s
            s.session_start("eng-a", "a.example.com")
            open({str(ready)!r}, "w").write("1")
            while not os.path.exists({str(go)!r}):
                time.sleep(0.05)
            c = get_config().scope_check
            print(json.dumps({{"a": c("x.a.example.com").allowed, "b": c("b.example.com").allowed,
                              "pointer": json.load(open({str(Path(tmp) / '_current.json')!r}))["engagement"]}}))
        """)
        env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
        p1 = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(200):
            if ready.exists():
                break
            time.sleep(0.05)
        p2 = subprocess.run([sys.executable, str(REPO / "cli.py"), "--mode", "bugbounty", "session-start", "eng-b",
                             "b.example.com"], env=env, capture_output=True, text=True, timeout=60)
        go.write_text("1")
        out, err = p1.communicate(timeout=60)
        res = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
        check("other process switched the shared pointer to B", res.get("pointer") == "eng-b", err[-300:])
        check("pinned process still uses A's scope (no accidental sharing)", res.get("a") is True and res.get("b") is False,
              str(res))
        # parallel CLIs pinned by env
        outs = {}
        for eng, tgt in (("eng-a", "x.a.example.com"), ("eng-b", "x.a.example.com")):
            c = subprocess.run([sys.executable, str(REPO / "cli.py"), "--mode", "bugbounty", "scope", "check", tgt],
                               env={**env, "PENTEST_MCP_ENGAGEMENT": eng}, capture_output=True, text=True, timeout=60)
            outs[eng] = json.loads(c.stdout)["allowed"]
        check("PENTEST_MCP_ENGAGEMENT pins parallel CLI processes", outs == {"eng-a": True, "eng-b": False}, str(outs))
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        sessionmod.clear_pin()
        shutil.rmtree(tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def test_interfaces():
    print("\n[interfaces: MCP, CLI, scripts]")
    import server
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("scope_validate/show/check/summary exposed via MCP",
          {"scope_validate", "scope_show", "scope_check", "scope_summary"} <= names)
    tmp = tempfile.mkdtemp(prefix="scope-cli-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    try:
        f = Path(tmp) / "s.yaml"
        f.write_text(SCOPE_A)
        s = subprocess.run([sys.executable, str(REPO / "cli.py"), "--mode", "bugbounty", "session-start", "cli",
                            "a.example.com", "--scope-file", str(f)], env=env, capture_output=True, text=True, timeout=60)
        check("CLI session-start --scope-file", s.returncode == 0 and json.loads(s.stdout)["scope_file"]["sha256"])
        c = subprocess.run([sys.executable, str(REPO / "cli.py"), "--mode", "bugbounty", "scope", "check",
                            "secret.a.example.com"], env=env, capture_output=True, text=True, timeout=60)
        check("CLI scope check: excluded -> exit 3", c.returncode == 3 and json.loads(c.stdout)["status"] == "excluded")
        sm = subprocess.run([sys.executable, str(REPO / "scripts/scope/scope_summary.py"), "--mode", "bugbounty"],
                            env=env, capture_output=True, text=True, timeout=60)
        out = json.loads(sm.stdout)
        check("script scope_summary", out["in_scope"]["wildcard"] == 1 and out["out_of_scope"] == 1)
        v = subprocess.run([sys.executable, str(REPO / "scripts/scope/scope_validate.py"), str(f)], env=env,
                           capture_output=True, text=True, timeout=60)
        check("script scope_validate", v.returncode == 0 and json.loads(v.stdout)["valid"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 70)
    print("Scope-file policy tests")
    print("=" * 70)
    for t in [test_wildcards_and_root, test_url_paths, test_exclusions, test_ports_schemes_ips, test_restrictions,
              test_malformed, test_persistence, test_web_integration, test_cname_and_dns,
              test_service_and_nmap_integration, test_engagement_isolation, test_interfaces]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
