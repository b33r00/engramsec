#!/usr/bin/env python3
"""P6 web enumeration & attack-surface discovery tests (self-contained; no pytest).

Everything runs against tests/web_lab.py — a controlled local web application
on 127.0.0.1 — inside an isolated temporary engagement store.
"""
from __future__ import annotations

import asyncio
import hashlib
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
os.environ["HTB_TOKEN"] = "SECRET-TOKEN-XYZ"

from config import load_config, set_config, get_config
import evidence
import inventory
import session as sessionmod
import trace as tracemod
from tests import web_lab
from tools import jwt_analyze as jwtmod
from tools import web, web_surface as ws, webcore

PASS, FAIL, SKIP = [], [], []
LAB = web_lab.start()
WL = None


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def run(coro):
    return asyncio.run(coro)


class engagement:
    """Isolated engagement store + mode for one test."""
    def __init__(self, mode="ctf", scope=None, **cfg):
        self.mode, self.scope, self.cfg = mode, scope, cfg

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="p6-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope, **self.cfg))
        r = sessionmod.session_start("p6-test", "127.0.0.1", scope=self.scope)
        assert r["status"] in ("started", "resumed"), r
        for k, v in self.cfg.items():  # session_start rebuilt scope; keep test overrides
            set_config(get_config().with_overrides(**{k: v}))
        LAB.clear()
        webcore.LIMITER.reset_stats()
        return Path(self.tmp) / "p6-test"

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def wordlist() -> str:
    global WL
    if WL is None:
        d = tempfile.mkdtemp(prefix="p6wl-")
        WL = os.path.join(d, "wl.txt")
        Path(WL).write_text("admin\nbackup\nconfig.php\n.git/HEAD\nnothere\nabout\nproducts\nindex\n")
    return WL


def events(tool=None):
    return tracemod.list_events(tool=tool)


# ---------------------------------------------------------------- units


def test_normalization_units():
    print("\n[URL normalization, templating, dedup]")
    n = webcore.normalize_url
    check("lowercase host + default port dropped", n("HTTP://Example.COM:80/a") == "http://example.com/a")
    check("dot segments + duplicate slashes", n("http://x/a//b/../c/") == "http://x/a/c/")
    check("query sorted, fragment dropped", n("http://x/p?b=2&a=1#frag") == "http://x/p?a=1&b=2")
    check("relative resolved against base", n("../y?q=1", "http://x/a/b/c") == "http://x/a/y?q=1")
    check("non-web schemes rejected", n("javascript:alert(1)") is None and n("mailto:a@b") is None)
    check("protocol-relative handled", n("//cdn.x/lib.js").startswith("http://cdn.x/"))
    t, p = webcore.template_path("/users/123/orders/3f2a1c4e-1b2c-4d5e-8f90-123456789abc")
    check("numeric + uuid path params templated",
          t == "/users/{users_id}/orders/{orders_uuid}" and p == ["users_id", "orders_uuid"], t)
    t2, p2 = webcore.template_path("/api/v1/users/{userId}/profile")
    check("JS template placeholder kept as path param", p2 == ["userId"], str(p2))
    d1 = webcore.discovery("http://x/a?id=1", source="s", tool="t")
    d2 = webcore.discovery("http://x/a?id=1", source="s", tool="t", status=200)
    merged = webcore.dedup_discoveries([d1, d2])
    check("dedup merges richer record", len(merged) == 1 and merged[0]["status"] == 200)
    d3 = webcore.discovery("http://x/login?password=hunter2&u=bob", source="s", tool="t")
    check("sensitive query values redacted in discovery",
          d3["query_params"]["password"] == "<redacted>" and "hunter2" not in json.dumps(d3))


def test_parsers_units():
    print("\n[sitemap / robots / HTML / JS parsing units]")
    rb = webcore.parse_robots(web_lab.ROBOTS + "Disallow: /tmp/*.bak$\n# comment\n")
    check("robots disallow/allow parsed", rb["disallow"][:2] == ["/admin", "/secret-backup/"]
          and rb["allow"] == ["/public"], str(rb))
    check("robots wildcard truncated to prefix", "/tmp/" in rb["disallow"], str(rb["disallow"]))
    check("robots sitemap directive", rb["sitemaps"] == ["/sitemap.xml"])
    idx = webcore.parse_sitemap(web_lab.SITEMAP_INDEX.format(base="http://h"))
    check("sitemap index detected", idx["is_index"] and idx["sitemaps"] == ["http://h/sitemap-pages.xml"])
    pg = webcore.parse_sitemap(web_lab.SITEMAP_PAGES.format(base="http://h"))
    check("sitemap locs parsed", "http://h/products?id=1" in pg["locs"] and len(pg["locs"]) == 4)
    links = webcore.extract_links(web_lab.INDEX)
    check("HTML links/scripts extracted", "/about" in links["links"] and "/static/app.js" in links["scripts"])
    check("form + inputs extracted", links["forms"][0]["method"] == "POST"
          and set(links["forms"][0]["inputs"]) == {"username", "password", "csrf_token"})
    check("inline JS captured", any("/api/v2/orders" in j for j in links["inline_js"]))
    js = webcore.extract_js_endpoints(web_lab.APP_JS)
    check("JS: fetch() endpoint", "/api/v1/users/123" in js, str(js))
    check("JS: axios endpoint with query", "/api/v2/orders?status=open" in js)
    check("JS: template literal endpoint", any("${userId}" in j for j in js))
    check("JS: absolute URL", "https://cdn.offscope.invalid/lib.js" in js)
    check("JS: MIME/date noise excluded", "text/html" not in js and "MM/DD/YYYY" not in js, str(js))
    # ffuf 2.1.0 can drop a result from its -o JSON file under concurrency; the per-result -json
    # stdout stream must be merged in (deduplicated by URL), never replace the file
    d = Path(tempfile.mkdtemp(prefix="p6ffuf-"))
    rec = lambda u, s, n: {"url": "http://h/" + u, "status": s, "length": n, "words": 1, "lines": 1,  # noqa: E731
                           "content-type": "text/plain", "redirectlocation": ""}
    (d / "o.json").write_text(json.dumps({"results": [rec("a", 200, 3), rec("b", 200, 4)]}))
    stdout = "\n".join(json.dumps(r) for r in (rec("b", 200, 4), rec("c", 200, 5))) + "\nnot json\n"
    rows = web._parse_scan_output("ffuf", d / "o.json", stdout, "http://h/")
    check("ffuf: rows missing from the -o file are recovered from -json stdout, no duplicates",
          sorted(r["url"] for r in rows) == ["http://h/a", "http://h/b", "http://h/c"], str(rows))
    shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- directory discovery


def test_directory_discovery():
    print("\n[directory / file / extension discovery]")
    with engagement() as base:
        r = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), extensions="zip,bak", tool="ffuf"))
        check("ffuf scan ran", r["status"] == "ran" and r["tool_used"] == "ffuf", r.get("dependency_message"))
        urls = {x["url"].replace(LAB.base, "") for x in r["results"]}
        check("found /admin, /backup.zip, /config.php.bak, /.git/HEAD",
              {"/admin", "/backup.zip", "/config.php.bak", "/.git/HEAD"} <= urls, str(urls))
        check("404 noise not reported", "/nothere" not in urls)
        check("status code analysis", r["status_histogram"].get("200", 0) >= 4 and "301" in r["status_histogram"])
        check("content-length analysis present", "top_groups" in r["length_analysis"])
        check("directory classified via redirect", any(x["url"].endswith("/admin") and x["kind"] == "directory"
                                                     for x in r["results"]))
        check("sensitive paths flagged", r["counts"]["sensitive"] >= 3)
        check("raw tool output stored as evidence", bool(r["raw_evidence_id"])
              and (base / "raw" / f"{r['raw_evidence_id']}.json").exists())
        check("schema compat: result.cmd list", isinstance(r["result"]["cmd"], list))
        g = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), extensions="zip,bak", tool="gobuster",
                                 force=True))
        gurls = {x["url"].replace(LAB.base, "") for x in g["results"]}
        check("gobuster parsed to same normalized schema", g["tool_used"] == "gobuster"
              and {"/admin", "/backup.zip"} <= gurls, str(gurls))
        f = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="ffuf", mode="file", extensions="bak"))
        check("file mode (word x ext)", f["status"] == "ran"
              and any(x["url"].endswith("/config.php.bak") for x in f["results"]) is False
              and f["wordlist_size"] >= 5, f"size={f.get('wordlist_size')}")
        e = run(web.web_dir_scan(LAB.base, tool="ffuf", mode="ext", base_name="config.php",
                                 extensions="bak,old,txt"))
        check("extension discovery mode finds config.php.bak",
              any(x["url"].endswith("/config.php.bak") for x in e["results"]), str(e.get("results")))
        flt = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="ffuf", filter_codes="301", force=True))
        check("response filtering (filter_codes)", "301" not in flt["status_histogram"], str(flt["status_histogram"]))
        old = run(web.web_dir_scan(LAB.base, wordlist(), "", force=True))  # legacy positional signature
        check("legacy positional call still works", old["status"] == "ran")


# ---------------------------------------------------------------- vhosts


def test_vhost_matching():
    print("\n[vhost enumeration]")
    with engagement():
        r = run(ws.vhost_enum(LAB.base, domain="lab.test"))
        names = {v["vhost"] for v in r["vhosts"]}
        check("dev + admin vhosts matched by fingerprint", names == {"dev.lab.test", "admin.lab.test"}, str(names))
        check("baselines collected (default + random)", len(r["baselines"]) == 2)
        check("vhost discoveries recorded in inventory", len(inventory.vhosts()) == 2)
        cands = [f"p{i}.wild.test" for i in range(8)] + ["dev.lab.test"]
        w = run(ws.vhost_enum(LAB.base, candidates=cands))
        check("catch-all cluster deduplicated", w["counts"]["catch_all_clusters"] == 1
              and {v["vhost"] for v in w["vhosts"]} == {"dev.lab.test"}, json.dumps(w["counts"]))
        again = run(ws.vhost_enum(LAB.base, domain="lab.test"))
        check("repeat run served from artifact cache", again.get("cached") is True)
    with engagement(mode="bugbounty", scope=["127.0.0.1/32", "dev.lab.test"]):
        r = run(ws.vhost_enum(LAB.base, domain="lab.test", force=True))
        hosts = {e["host"] for e in LAB.log}
        check("out-of-scope candidates skipped", r["counts"]["skipped_out_of_scope"] >= 1
              and "admin.lab.test" in r["skipped_out_of_scope_sample"], json.dumps(r["counts"]))
        check("out-of-scope candidate never requested", "admin.lab.test" not in hosts, str(hosts))
        check("in-scope candidate matched", any(v["vhost"] == "dev.lab.test" for v in r["vhosts"]))
        check("discovered host NOT auto-authorized", not get_config().in_scope("admin.lab.test")
              and "admin.lab.test" not in get_config().scope)


# ---------------------------------------------------------------- scope & redirects


def test_redirect_scope():
    print("\n[scope enforcement & redirect revalidation]")
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]):
        r = run(webcore.fetch(LAB.base + "/redirect-out"))
        check("off-scope redirect blocked", bool(r.get("redirect_blocked"))
              and r["redirect_blocked"]["scope_status"] == "out_of_scope", str(r.get("redirect_blocked")))
        check("chain records blocked hop", r["redirect_chain"][-1].get("blocked") is True)
        ok = run(webcore.fetch(LAB.base + "/redirect-in"))
        check("in-scope redirect followed", ok["status_code"] == 200 and ok["final_url"].endswith("/admin/"))
        sm = run(ws.sitemap_build(LAB.base))
        check("crawler reports blocked redirect", sm["counts"]["redirects_blocked"] >= 1, json.dumps(sm["counts"]))
        check("off-scope refs recorded as external, not requested",
              sm["counts"]["external_refs"] >= 2 and all(e["host"] in ("127.0.0.1",) for e in LAB.log))
        ext = ws.endpoint_inventory("externals")
        check("externals listed with out_of_scope status", ext["total"] >= 2
              and all(e["scope_status"] == "out_of_scope" for e in ext["external_refs"]))
        sh = run(ws.screenshot_capture(LAB.base + "/redirect-out"))
        check("screenshot refused when redirect leaves scope", sh["status"] == "denied", sh.get("status"))
        rp = run(ws.http_repeat(raw_request="GET /redirect-out HTTP/1.1\nHost: 127.0.0.1\n\n",
                                base_url=LAB.base, follow_redirects=True))
        check("http_repeat revalidates redirects", bool(rp["response"].get("redirect_blocked")))
        for name, coro in [
            ("web_dir_scan", web.web_dir_scan("http://10.9.9.9/", wordlist=wordlist())),
            ("vhost_enum", ws.vhost_enum("http://10.9.9.9/", domain="x.test")),
            ("sitemap_build", ws.sitemap_build("http://10.9.9.9/")),
            ("http_diff", ws.http_diff(url_a="http://10.9.9.9/a")),
            ("screenshot_capture", ws.screenshot_capture("http://10.9.9.9/")),
            ("http_repeat", ws.http_repeat(raw_request="GET / HTTP/1.1\nHost: 10.9.9.9\n\n")),
        ]:
            out = run(coro)
            check(f"{name}: out-of-scope target denied", out["status"] == "denied", out.get("status"))
    with engagement(mode="bugbounty", scope=["127.0.0.1/32"]):
        set_config(get_config().with_overrides(scope=[]))
        r = run(web.web_dir_scan(LAB.base, wordlist=wordlist()))
        check("missing bugbounty scope fails closed", r["status"] == "denied" and "non-empty scope" in r["reason"])
        check("nothing requested when scope missing", len(LAB.log) == 0)


def test_cname_boundary():
    print("\n[CNAME scope boundary]")
    async def fake(host):
        return {"app.lab.test": ["edge.cdn-provider.net"], "ok.lab.test": ["origin.lab.test"]}.get(host, [])
    webcore.CNAME_RESOLVER = fake
    try:
        with engagement(mode="bugbounty", scope=["lab.test", "127.0.0.1/32"]):
            reason = run(webcore.cname_gate("http://app.lab.test/"))
            check("in-scope host aliased out of scope refused", reason and "CNAME scope boundary" in reason, reason)
            check("in-scope CNAME target allowed", run(webcore.cname_gate("http://ok.lab.test/")) is None)
            r = run(ws.sitemap_build("http://app.lab.test/"))
            check("tool denied on CNAME boundary", r["status"] == "denied" and "CNAME" in r["reason"])
        with engagement(mode="ctf"):
            check("CTF mode does not apply CNAME gate", run(webcore.cname_gate("http://app.lab.test/")) is None)
    finally:
        webcore.CNAME_RESOLVER = None


# ---------------------------------------------------------------- sitemap / JS / inventory


def test_sitemap_and_js():
    print("\n[sitemap build + JS endpoint extraction + parameter inventory]")
    with engagement():
        r = run(ws.sitemap_build(LAB.base, use_katana="auto"))
        check("sitemap_build ran", r["status"] == "ran", r.get("status"))
        check("robots + sitemap + crawl + js sources used",
              {"robots.txt", "sitemap", "crawl:builtin", "js"} <= set(r["sources_used"]), str(r["sources_used"]))
        check("sitemap index followed", "/sitemap-pages.xml" in " ".join(
            json.dumps(evidence.load_evidence(r["normalized_evidence_id"])["sitemaps"]).split()))
        check("robots disallow captured", "/secret-backup/" in r["robots"]["disallow"])
        q = ws.endpoint_inventory("query", source="js", limit=100)
        tmpl = {e["url_template"].replace(LAB.base, "") for e in q["endpoints"]}
        check("JS endpoints in inventory", {"/api/v1/users/{users_id}", "/api/v2/orders",
                                            "/api/v1/users/{userId}/profile"} <= tmpl, str(tmpl))
        params = {p["name"]: p for p in ws.endpoint_inventory("params")["parameters"]}
        check("query params inventoried", {"id", "sort", "status"} <= set(params))
        check("path params inventoried", "products_id" in params and "path" in params["products_id"]["locations"])
        check("form params inventoried, secrets redacted", params["password"]["locations"] == ["form"]
              and params["csrf_token"]["examples"] == ["<redacted>"])
        forms = ws.endpoint_inventory("query", method="POST")
        check("form endpoint recorded as POST, never submitted",
              forms["total"] == 1 and not any(e["method"] == "POST" for e in LAB.log))
        n_before = inventory.stats()["endpoints"]
        run(ws.sitemap_build(LAB.base, force=True))
        check("re-discovery deduplicated (no new endpoints)", inventory.stats()["endpoints"] == n_before)
        page = ws.endpoint_inventory("query", limit=3)
        check("inventory pagination (token efficiency)", page["count"] == 3 and page["more"] is True)


# ---------------------------------------------------------------- http_diff


def test_http_diff():
    print("\n[HTTP response comparison]")
    with engagement() as base:
        same = run(ws.http_diff(url_a=LAB.base + "/about", url_b=LAB.base + "/about"))
        check("identical responses -> identical (volatile headers ignored)", same["verdict"] == "identical",
              same.get("verdict"))
        diff = run(ws.http_diff(url_a=LAB.base + "/about", url_b=LAB.base + "/products"))
        check("different bodies -> different", diff["verdict"] == "different"
              and diff["body"]["similarity"] < 1 and diff["length"]["delta"] == 6)
        check("unified diff preview returned", any(l.startswith("+<html>") for l in diff["diff_preview"]))
        st = run(ws.http_diff(url_a=LAB.base + "/about", url_b=LAB.base + "/nothere"))
        check("status code difference", st["status_code"] == {"a": 200, "b": 404, "same": False})
        hd = run(ws.http_diff(url_a=LAB.base + "/echo", headers_b={"X-Test": "1"}))
        check("header variant comparison (url_b defaults to url_a)", hd["verdict"] in ("different", "equivalent"))
        rd = run(ws.http_diff(url_a=LAB.base + "/redirect-in", url_b=LAB.base + "/admin/"))
        check("redirect behaviour compared", rd["redirects"]["same"] is False and rd["redirects"]["a"])
        ev = evidence.load_evidence(diff["diff_evidence_id"])
        check("comparison stored as evidence", ev and ev["kind"] == "http_diff" and "unified_diff" in ev)
        ea, eb = diff["a"]["evidence_id"], diff["b"]["evidence_id"]
        fromev = run(ws.http_diff(a_evidence_id=ea, b_evidence_id=eb))
        check("diff from stored evidence ids", fromev["verdict"] == "different" and fromev["a"]["source"] == "evidence")


# ---------------------------------------------------------------- JWT


def _b64(o):
    import base64
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def test_jwt():
    print("\n[JWT parsing]")
    now = int(time.time())
    hs = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'u1', 'iat': now, 'exp': now + 3600, 'iss': 'a', 'aud': 'b'})}.c2lnbmF0dXJl"
    a = jwtmod.analyze_token(hs)
    codes = {i["code"] for i in a["issues"]}
    check("HS256 decoded, alg identified", a["alg"] == "HS256" and a["payload"]["sub"] == "u1")
    check("expiry inspected", a["standard_claims"]["expired"] is False and 0 < a["standard_claims"]["expires_in_s"] <= 3600)
    check("symmetric flagged as info only", "symmetric_hmac" in codes and a["max_severity_hint"] == "info", str(codes))
    none = jwtmod.analyze_token(web_lab.JWT_NONE)
    check("alg none -> high", "alg_none" in {i["code"] for i in none["issues"]} and none["max_severity_hint"] == "high")
    check("missing exp flagged", "no_expiry" in {i["code"] for i in none["issues"]})
    weird = f"{_b64({'alg': 'RS256', 'jku': 'http://evil/jwks', 'kid': '../../dev/null'})}." \
            f"{_b64({'exp': now + 400 * 86400, 'iat': now, 'password': 'hunter2'})}.c2ln"
    w = jwtmod.analyze_token(weird)
    wc = {i["code"] for i in w["issues"]}
    check("jku + suspicious kid + long lifetime + sensitive claims flagged",
          {"header_jku", "suspicious_kid", "long_lifetime", "sensitive_claims"} <= wc, str(wc))
    check("sensitive claim value redacted", w["payload"]["password"] == "<redacted>"
          and "hunter2" not in json.dumps(w))
    check("JWE recognized", jwtmod.analyze_token("eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d")["format"] == "JWE")
    check("garbage handled", jwtmod.analyze_token("not.a")["format"] == "invalid")
    with engagement() as base:
        r = run(jwtmod.jwt_analyze(token=weird))
        blob = json.dumps(r)
        sig_seg = weird.split(".")[1]
        check("token never echoed", weird not in blob and sig_seg not in blob)
        check("candidate observation created for concerns", bool(r.get("observation_ids"))
              and evidence.get_finding(r["observation_ids"][0])["verification_status"] == "candidate")
        disk = "".join(p.read_text() for p in (base / "raw").glob("*.json")) + (base / "trace.ndjson").read_text()
        check("token not stored in evidence or trace", sig_seg not in disk)
        f = run(webcore.fetch(LAB.base + "/set-token"))
        r2 = run(jwtmod.jwt_analyze(evidence_id=f["evidence_id"]))
        check("JWTs found inside stored evidence", r2["status"] == "ran" and r2["count"] == 1
              and r2["analyses"][0]["alg"] == "none")
        check("no brute force / forgery requests made", not any("set-token" not in e["path"] for e in LAB.log))


# ---------------------------------------------------------------- http_repeat / sanitization


def test_request_sanitization():
    print("\n[http_repeat: sanitization, provenance, method policy]")
    raw = ("GET /echo?token=TOPSECRET&x=1 HTTP/1.1\nHost: 127.0.0.1\nAuthorization: Bearer AUTHSECRET\n"
           "Cookie: sid=COOKIESECRET\nX-Api-Key: APIKEYSECRET\nAccept: text/plain\n\n")
    with engagement() as base:
        r = run(ws.http_repeat(raw_request=raw, base_url=LAB.base))
        sent = LAB.log[-1]["headers"]
        check("credentials stripped by default (not sent)",
              not any(k.lower() in ("authorization", "cookie", "x-api-key") for k in sent), str(list(sent)))
        check("stripped headers reported", set(r["stripped_headers"]) == {"Authorization", "Cookie", "X-Api-Key"})
        check("provenance preserved", r["provenance"]["source"] == "raw_request"
              and evidence.load_evidence(r["provenance"]["source_evidence_id"]) is not None)
        out = json.dumps(r)
        check("no secrets in response", not any(s in out for s in ("TOPSECRET", "AUTHSECRET", "COOKIESECRET")), "")
        r2 = run(ws.http_repeat(raw_request=raw, base_url=LAB.base, include_credentials=True))
        sent2 = LAB.log[-1]["headers"]
        check("include_credentials sends auth", sent2.get("Authorization") == "Bearer AUTHSECRET")
        out2 = json.dumps(r2)
        check("...but output still sanitized", "AUTHSECRET" not in out2 and "COOKIESECRET" not in out2)
        tr = (base / "trace.ndjson").read_text()
        check("trace contains no secrets", not any(s in tr for s in ("TOPSECRET", "AUTHSECRET", "COOKIESECRET")))
        # replay a stored evidence record -> provenance links back to the source run
        f = run(webcore.fetch(LAB.base + "/about", tool="manual"))
        r3 = run(ws.http_repeat(evidence_id=f["evidence_id"]))
        check("replay from evidence keeps provenance + compares", r3["provenance"]["source_evidence_id"]
              == f["evidence_id"] and r3["comparison_with_original"]["status_same"] is True)
        LAB.clear()
        post = "POST /echo HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/x-www-form-urlencoded\n\npassword=PW1&a=1"
        d = run(ws.http_repeat(raw_request=post, base_url=LAB.base))
        check("state-changing method denied without approval", d["status"] == "denied" and d.get("policy") == "method")
        check("denied POST never reached the target", not LAB.log)
        a = run(ws.http_repeat(raw_request=post, base_url=LAB.base, approve_state_change=True))
        check("explicitly approved POST runs", a["status"] == "ran" and LAB.log[-1]["method"] == "POST")
        check("POST body sanitized in output", "PW1" not in json.dumps(a))
        dn = [e for e in events("http_repeat") if e["status"] == "denied"]
        check("denied replay traced", len(dn) == 1 and dn[0]["policy_decision"] == "denied")
        hb = run(webcore.fetch(LAB.base + "/echo", method="DELETE"))
        check("fetch() itself refuses unapproved DELETE", hb["status"] == "denied")


# ---------------------------------------------------------------- correlation / evidence / trace


def test_correlation_evidence_trace():
    print("\n[finding correlation, evidence immutability, trace generation]")
    with engagement() as base:
        run(ws.vhost_enum(LAB.base, domain="lab.test"))
        sm = run(ws.sitemap_build(LAB.base))
        ds = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="ffuf"))
        q = ws.endpoint_inventory("query", path_contains="/.git/HEAD")
        eid = q["endpoints"][0]["endpoint_id"]
        show = ws.endpoint_inventory("show", endpoint_id=eid)
        chain = show["chain"]
        check("chain: subdomain -> service -> discovery -> endpoint",
              chain["subdomain"]["host"] == "127.0.0.1" and chain["service"]["origin"] == LAB.base
              and chain["discovery"][0]["tool"] == "web_dir_scan")
        check("chain: endpoint -> observation", len(chain["observations_and_findings"]) >= 1)
        check("scanner observations are candidates, never verified",
              all(f["verification_status"] == "candidate" for f in evidence.list_findings()))
        obs = chain["observations_and_findings"][0]["finding_id"]
        check("finding back-references endpoint", eid in evidence.get_finding(obs).get("endpoint_ids", []))
        check("observation records origin evidence", bool(evidence.get_finding(obs)["evidence_ids"]))
        check("endpoint run refs link to trace", bool(show["run_refs"]) and tracemod.get_event(show["run_refs"][0]))
        f = evidence.add_finding("Exposed .git directory", LAB.base + "/.git/HEAD", tool="manual",
                                 severity="medium", lead_priority="high")
        lk = ws.endpoint_inventory("link", endpoint_id=eid, finding_id=f["finding_id"])
        check("manual finding linked to endpoint", lk["linked"] == 1
              and eid in evidence.get_finding(f["finding_id"])["endpoint_ids"])
        vh = ws.endpoint_inventory("query", kind="vhost")
        # v1.0.1: CTF scope is enforced — a discovered vhost name is recorded
        # (vhosts + external refs) but never promoted to an authorized endpoint
        import inventory as _inv
        with _inv._locked(None, write=False) as _d:
            vrec = dict((_d or {}).get("vhosts", {}))
        check("vhost discovery recorded, labelled out_of_scope (not authorized)",
              bool(vrec) and all(v["scope_status"] == "out_of_scope" for v in vrec.values())
              and vh["total"] == 0, f"{vrec} {vh.get('total')}")

        # evidence immutability
        raw_files = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (base / "raw").iterdir()}
        evidence.update_finding(obs, verification_status="false_positive", lead_priority="dead_end", note="t")
        run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="ffuf", force=True))
        run(ws.sitemap_build(LAB.base, force=True))
        changed = [p for p, h in raw_files.items() if hashlib.sha256(p.read_bytes()).hexdigest() != h]
        check("existing evidence never rewritten", not changed, str(changed[:3]))
        e1 = evidence.store_evidence("http", "t", "x", {"request": {"u": 1}, "response": {"s": 2}})
        e2 = evidence.store_evidence("http", "t", "x", {"request": {"u": 1}, "response": {"s": 2}})
        check("content-addressed evidence dedup", e1["evidence_id"] == e2["evidence_id"]
              and e1["created_at"] == e2["created_at"])
        check("raw ffuf JSON kept verbatim", (base / "raw" / f"{ds['raw_evidence_id']}.json").exists()
              and any(p.suffix == ".json" and p.stem == ds["raw_evidence_id"] for p in (base / "raw").iterdir()))

        # trace generation
        for tool in ("vhost_enum", "sitemap_build", "web_dir_scan"):
            ev = [e for e in events(tool) if e["kind"] == "execution"]
            check(f"{tool}: execution trace with evidence + finding refs",
                  bool(ev) and ev[0]["evidence_refs"] and ev[0]["finding_refs"] and ev[0]["output_sha256"])
        cached = run(ws.sitemap_build(LAB.base))
        check("cache hit recorded as trace op", cached.get("cached") and
              tracemod.get_event(cached["run_id"])["kind"] == "op")
        ws.endpoint_inventory("stats")
        check("endpoint_inventory traced as op", any(e["tool"] == "endpoint_inventory" for e in events()))
        prog = tracemod.progress()
        check("progress marks web_enumeration stage", prog["completed_stages"]["web_enumeration"] is True)


# ---------------------------------------------------------------- rate limits


def test_rate_limits():
    print("\n[centralized rate limiting & concurrency]")
    with engagement(rate_limit=5.0):
        async def burst():
            return await asyncio.gather(*[webcore.fetch(LAB.base + "/about", store=False) for _ in range(8)])
        t0 = time.monotonic()
        run(burst())
        dt = time.monotonic() - t0
        ts = sorted(e["ts"] for e in LAB.log)
        check("8 requests at 5 req/s take >= 1.3s", dt >= 1.3, f"{dt:.2f}s")
        check("server-side spacing respects rate", (ts[-1] - ts[0]) >= 1.3, f"{ts[-1]-ts[0]:.2f}s")
        check("limiter throttled", webcore.LIMITER.throttled >= 6, str(webcore.LIMITER.throttled))
        fl = webcore.rate_flags("ffuf", 10)
        check("rate mapped onto ffuf (paced at 90% of the 5 req/s budget)",
              "-rate" in fl and fl[fl.index("-rate") + 1] == "4", str(fl))
        check("rate mapped onto feroxbuster", "--rate-limit" in webcore.rate_flags("feroxbuster", 10))
        check("rate mapped onto gobuster (delay)", "--delay" in webcore.rate_flags("gobuster", 10))
        r = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="ffuf"))
        check("ffuf invoked with central rate", "-rate" in r["result"]["cmd"])
    with engagement(threads=2):
        async def par():
            return await asyncio.gather(*[webcore.fetch(LAB.base + "/about", store=False) for _ in range(10)])
        run(par())
        check("concurrency capped by config.threads", webcore.LIMITER.max_inflight <= 2,
              str(webcore.LIMITER.max_inflight))
        check("requested threads capped", webcore.effective_threads(500) == 2)


# ---------------------------------------------------------------- missing dependencies


def test_missing_dependencies():
    print("\n[missing dependencies]")
    with engagement():
        sm = run(ws.sitemap_build(LAB.base, passive=True))
        notes = " ".join(sm["dependency_notes"])
        if shutil.which("katana"):
            SKIP.append("katana-missing")
        else:
            check("katana missing -> built-in crawler + note", sm["crawler"] == "builtin" and "katana" in notes)
        if not shutil.which("gau"):
            check("gau missing -> passive source skipped with note", "gau" in notes)
        if not shutil.which("feroxbuster"):
            fx = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), tool="feroxbuster"))
            check("requested feroxbuster missing -> fallback + install hint",
                  fx["status"] == "ran" and fx["tool_used"] != "feroxbuster"
                  and "feroxbuster not installed" in fx["dependency_message"])
        orig = web.depman.is_available
        orig_ws = ws.depman.is_available
        web.depman.is_available = lambda t: False
        ws.depman.is_available = lambda t: False
        try:
            u = run(web.web_dir_scan(LAB.base, wordlist=wordlist(), force=True))
            check("no dir tool -> unavailable", u["status"] == "unavailable")
            check("unavailable traced as missing_dependency",
                  events("web_dir_scan")[-1]["status"] == "missing_dependency")
            s = run(ws.screenshot_capture(LAB.base))
            check("no browser -> screenshot unavailable", s["status"] == "unavailable")
            check("no finding created for unavailable tool", not s.get("observation_ids"))
        finally:
            web.depman.is_available = orig
            ws.depman.is_available = orig_ws


def test_screenshot():
    print("\n[screenshot capture]")
    engines, _ = ws._screenshot_engines()
    if not engines:
        SKIP.append("screenshot (no engine)")
        print("  [SKIP] no screenshot engine installed")
        return
    with engagement() as base:
        r = run(ws.screenshot_capture(LAB.base))
        if not r.get("captured"):
            SKIP.append("screenshot (engine produced no image)")
            print(f"  [SKIP] engines {r.get('attempts')} produced no image in this environment")
            return
        p = Path(r["screenshot_path"])
        check("screenshot stored in engagement evidence", p.exists() and p.parent == base / "raw")
        check("PNG content", p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n")
        ev = evidence.load_evidence(r["screenshot_evidence_id"])
        check("screenshot evidence immutable + metadata", ev["immutable"] and ev["kind"] == "screenshot")


# ---------------------------------------------------------------- interfaces


def test_interfaces():
    print("\n[interfaces: MCP server, CLI, standalone scripts share one core]")
    import server
    names = set()
    try:
        tools = asyncio.run(server.mcp.list_tools())
        names = {t.name for t in tools}
    except Exception:  # noqa: BLE001
        names = {n for n in dir(server)}
    p6 = {"web_dir_scan", "vhost_enum", "sitemap_build", "endpoint_inventory", "http_repeat",
          "http_diff", "jwt_analyze", "screenshot_capture"}
    check("all P6 tools exposed over MCP", p6 <= names, str(p6 - names))
    check("legacy web tools still exposed", {"http_probe", "ffuf_fuzz", "nikto_scan"} <= names)
    tmp = tempfile.mkdtemp(prefix="p6cli-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    try:
        subprocess.run([sys.executable, str(REPO / "cli.py"), "session-start", "clit", "127.0.0.1"],
                       env=env, capture_output=True, text=True, timeout=60)
        c = subprocess.run([sys.executable, str(REPO / "cli.py"), "sitemap-build", LAB.base, "--max-pages", "5"],
                           env=env, capture_output=True, text=True, timeout=120)
        out = json.loads(c.stdout)
        check("CLI sitemap-build runs", c.returncode == 0 and out["status"] == "ran", c.stderr[-300:])
        s = subprocess.run([sys.executable, str(REPO / "scripts/web/endpoint_inventory.py"), "stats"],
                           env=env, capture_output=True, text=True, timeout=60)
        st = json.loads(s.stdout)
        check("standalone script reads same inventory", s.returncode == 0 and st["endpoints"] >= 1, s.stderr[-300:])
        d = subprocess.run([sys.executable, str(REPO / "scripts/web/web_dir_scan.py"), "--mode", "bugbounty",
                            "--scope", "10.0.0.0/8", LAB.base, "--wordlist", wordlist()],
                           env=env, capture_output=True, text=True, timeout=60)
        check("script honours --mode/--scope (denied, exit 3)", d.returncode == 3, f"rc={d.returncode}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 70)
    print(f"P6 web enumeration tests (lab: {LAB.base})")
    print("=" * 70)
    tests = [test_normalization_units, test_parsers_units, test_directory_discovery, test_vhost_matching,
             test_redirect_scope, test_cname_boundary, test_sitemap_and_js, test_http_diff, test_jwt,
             test_request_sanitization, test_correlation_evidence_trace, test_rate_limits,
             test_missing_dependencies, test_screenshot, test_interfaces]
    for t in tests:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    web_lab.stop()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
