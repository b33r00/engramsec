#!/usr/bin/env python3
"""Step 4 — SQLite FTS5 artifact index, retrieval, relations, scan reuse cache (no pytest)."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import artifact_index as ai
import artifacts as A
import engagement as E
import evidence
import inventory
import methodology as M
import metrics
import scan_cache
import service_inventory as si
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, set_config
from tests.service_lab import Lab
from tools.services import smtp

PASS, FAIL = [], []
SLAB = None


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def run(c):
    return asyncio.run(c)


class engagement:
    def __init__(self, name="ix", mode="ctf", scope=None, tmp=None):
        self.name, self.mode, self.scope, self.shared = name, mode, scope, tmp

    def __enter__(self):
        self.tmp = self.shared or tempfile.mkdtemp(prefix="ix-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        sessionmod.session_start(self.name, "10.0.0.5", scope=self.scope)
        self.dir = Path(self.tmp) / self.name
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        if not self.shared:
            shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def ran(tool, target, stdout):
    out = tracemod.finalize_tool(tool, target, {}, {"status": "ran", "result": {"cmd": [tool], "returncode": 0,
                                                                                "stdout": stdout}})
    out["ev"] = tracemod.get_event(out["run_id"])["evidence_refs"][0]
    return out


def populate():
    """A realistic little engagement across every store."""
    si.ingest(si.parse_nmap_text("Nmap scan report for 10.0.0.5\n445/tcp open microsoft-ds Samba smbd 4.6.2\n"
                                 "80/tcp open http nginx 1.18.0\n"), "scan_quick", "run-x", None)
    nm = ran("scan_quick", "10.0.0.5", "PORT STATE SERVICE\n445/tcp open microsoft-ds Samba smbd 4.6.2\n"
                                       "80/tcp open http nginx 1.18.0\nNmap done: 1 IP address")
    ff = evidence.store_evidence("web_results", "web_dir_scan", "http://10.0.0.5/", {
        "discoveries": [{"url": "http://10.0.0.5/api/", "status": 200}, {"url": "http://10.0.0.5/admin/", "status": 302},
                        {"url": "http://10.0.0.5/backup.zip", "status": 200}], "tool_used": "ffuf"})
    dns = evidence.store_evidence("dns", "dns_lookup", "lab.example.com", {
        "records": {"A": ["10.0.0.5"], "CNAME": ["edge.cdnprovider.test"], "TXT": ["v=spf1 include:mailer.test"]}})
    http = evidence.store_evidence("http", "http_probe", "http://10.0.0.5/api/", {
        "request": {"method": "GET", "url": "http://10.0.0.5/api/", "headers": {"Authorization": "Bearer XYZTOKEN987"}},
        "response": {"status": 200, "headers": {"Server": "nginx"},
                     "body": '{"service":"inventory api","version":"2.3"}', "body_length": 44}})
    inventory.upsert_discoveries([{"normalized_url": "http://10.0.0.5/api/users/{id}", "origin": "http://10.0.0.5",
                                   "host": "10.0.0.5", "scheme": "http", "port": 80, "method": "GET",
                                   "path": "/api/users/1", "path_template": "/api/users/{id}",
                                   "query_params": {"expand": "roles"}, "path_params": ["id"], "form_params": {},
                                   "scope_status": "unscoped", "source": "crawl", "evidence_ref": http["evidence_id"]}],
                                 "sitemap_build", evidence_refs=[http["evidence_id"]])
    f = evidence.add_finding("Exposed admin panel on nginx", "http://10.0.0.5/admin/", tool="web_dir_scan",
                             lead_priority="high", evidence_ids=[ff["evidence_id"]],
                             notes="Login form reachable without VPN; default credentials not tested")
    h = E.hypothesis_add("Backup archive contains database dump", "backup.zip may hold sql exports",
                         target="http://10.0.0.5/backup.zip", findings=[f["finding_id"]],
                         notes="size suggests compressed sql")
    M.methodology_mark("ctf.network.smb-enumeration", "in_progress")
    ep = next(iter(inventory.query(full=True, limit=5)["endpoints"]))["endpoint_id"]
    return {"nmap": nm, "ffuf": ff["evidence_id"], "dns": dns["evidence_id"], "http": http["evidence_id"],
            "finding": f["finding_id"], "hyp": h["hypothesis"]["id"], "endpoint": ep,
            "service": si.service_id("10.0.0.5", "tcp", 445)}


# ====================================================================== tests


def test_fts_and_indexing():
    print("\n[FTS5 availability, indexing, full-text search]")
    c = sqlite3.connect(":memory:")
    c.execute("CREATE VIRTUAL TABLE t USING fts5(a, content='', contentless_delete=1)")
    check("SQLite FTS5 (contentless_delete) available", True)
    with engagement() as e:
        ids = populate()
        st = ai.stats()
        for t in ("evidence", "finding", "hypothesis", "endpoint", "service", "methodology", "run"):
            check(f"doc type indexed: {t}", st["docs"].get(t, 0) >= 1, json.dumps(st["docs"]))
        check("index file per engagement under state/", (e.dir / "state" / "artifact_index.sqlite").exists())
        for q, want in [("samba", ids["nmap"]["ev"]), ("backup.zip", ids["ffuf"]), ("cdnprovider", ids["dns"]),
                        ('"inventory api"', ids["http"])]:
            r = A.artifact_search(q)
            check(f"search {q!r} finds the right artifact", any(h["id"] == want for h in r["hits"]),
                  json.dumps([h["id"] for h in r["hits"]]))
        check("search finding title/notes", A.artifact_search("default credentials")["findings"][0]["finding_id"]
              == ids["finding"])
        docs = A.artifact_search("database dump")["documents"]
        check("search hypotheses", any(d["id"] == ids["hyp"] for d in docs))
        check("search endpoints (sitemap/endpoint discovery)",
              any(d["id"] == ids["endpoint"] for d in A.artifact_search("expand")["documents"]))
        check("search services", any(d["id"] == ids["service"] for d in A.artifact_search("smbd")["documents"]))
        check("search methodology progress", any(d["doc_type"] == "methodology"
                                                 for d in A.artifact_search("smb enumeration")["documents"]))
        r = A.artifact_search("samba")
        h = r["hits"][0]
        check("compact result rows", {"artifact_id", "name", "type", "target", "scope_status", "summary",
                                      "relevance", "path"} <= set(h) and h["type"] == "nmap_scan"
              and h["path"].startswith("raw/"))
        check("snippet with field/line, bounded", h["snippet"] and len(h["snippet"]) < 300 and h["field"] == "stdout")
        check("never full content", "stdout" not in h and len(json.dumps(r)) < 6000)
        check("prefix query", A.artifact_search("cdnprov*")["total"] >= 1)
        check("bad query -> clean error", "status" in json.dumps(_err(lambda: A.artifact_search('"'))))
        check("regex mode keeps legacy linear search", A.artifact_search(r"Samba smbd \d", regex=True)["engine"] == "linear")


def _err(fn):
    try:
        return fn()
    except A.ArtifactError as e:
        return {"status": "error", "message": str(e)}


def test_ranking_filters_pagination():
    print("\n[relevance ranking, filters, pagination]")
    with engagement(mode="bugbounty", scope=["10.0.0.0/24"]) as e:
        ids = populate()
        evidence.store_evidence("command", "manual", "10.0.0.7", {"command": ["x"], "stdout": "word " * 400 + "kerberos"})
        evidence.store_evidence("command", "manual", "10.0.0.8", {"command": ["x"],
                                                                 "stdout": "kerberos kerberos kerberos ticket"})
        evidence.add_finding("Kerberos pre-authentication disabled", "10.0.0.9", tool="ldap_enum", trace_op=False)
        r = A.artifact_search("kerberos", limit=10)
        allrows = r["hits"] + r["findings"] + r["documents"]
        rel = sorted([x["relevance"] for x in allrows], reverse=True)
        check("relevance in (0,1], best == 1.0", rel[0] == 1.0 and all(0 < x <= 1 for x in rel))
        top_ev = r["hits"][0]
        check("dense match outranks a single mention in a long body", "10.0.0.8" in top_ev["target"])
        check("title (name) match ranks highly", r["findings"] and r["findings"][0]["relevance"] >= 0.5,
              json.dumps(allrows)[:400])
        evidence.store_evidence("command", "manual", "192.168.50.5", {"command": ["x"], "stdout": "kerberos realm"})
        check("filter scope_status=in_scope", all(x["scope_status"] == "in_scope" for x in
                                                  A.artifact_search("kerberos", scope_status="in_scope")["hits"]))
        oos = A.artifact_search("kerberos", scope_status="out_of_scope")["hits"]
        check("filter scope_status=out_of_scope", len(oos) == 1 and "192.168.50.5" in oos[0]["target"])
        check("filter target", all("10.0.0.8" in x["target"] for x in A.artifact_search("kerberos", target="10.0.0.8")["hits"]))
        check("filter type", all(x["type"] == "nmap_scan" for x in A.artifact_search("nginx", type="nmap_scan")["hits"]))
        check("filter tool", A.artifact_search("nginx", tool="http_probe")["hits"][0]["id"] == ids["http"])
        fr = A.artifact_search("backup", finding=ids["finding"])
        check("filter by finding (related docs only)", {x["id"] for x in fr["hits"]} == {ids["ffuf"]}
              and all(d["id"] in (ids["hyp"], ids["finding"]) for d in fr["documents"] + [{"id": f["finding_id"]} for f in fr["findings"]]))
        check("filter by service", A.artifact_search("samba", service=ids["service"])["total"] >= 1)
        check("filter by endpoint", any(x["id"] == ids["http"] for x in A.artifact_search("nginx", endpoint=ids["endpoint"])["hits"]))
        future = "2999-01-01T00:00:00"
        check("date range: since future -> none", A.artifact_search("kerberos", since=future)["total"] == 0)
        check("date range: until past -> none", A.artifact_search("kerberos", until="2000-01-01")["total"] == 0)
        p1 = A.artifact_search("kerberos", limit=2)
        p2 = A.artifact_search("kerberos", limit=2, offset=2)
        ids1 = [x.get("id") or x.get("finding_id") for x in p1["hits"] + p1["findings"] + p1["documents"]]
        ids2 = [x.get("id") or x.get("finding_id") for x in p2["hits"] + p2["findings"] + p2["documents"]]
        check("pagination: disjoint pages, more flag", p1["more"] and not set(ids1) & set(ids2) and p1["total"] >= 4)
        mo = A.artifact_search("kerberos", metadata_only=True)
        check("metadata-only query", all(set(x) <= {"id", "doc_type", "type", "target", "relevance"}
                                         for x in mo["hits"] + mo["documents"]))
        lst = A.artifact_list(type="dns_records")
        check("list with type filter from the index", lst["total"] == 1 and lst["artifacts"][0]["id"] == ids["dns"])
        check("list doc_type=all", A.artifact_list(doc_type="all", limit=200)["total"] > lst["total"])


def test_incremental():
    print("\n[incremental indexing, update/remove/reclassify/link, rebuild, corruption]")
    with engagement() as e:
        ids = populate()
        ai.sync()
        s1 = ai.sync()
        check("second sync re-indexes nothing", s1["indexed"] == 0 and s1["unchanged"] >= 5, json.dumps(s1))
        ev = evidence.store_evidence("command", "manual", "10.0.0.5", {"command": ["echo"], "stdout": "zebracorn42"})
        with sqlite3.connect(e.dir / "state" / "artifact_index.sqlite") as con:
            n = con.execute("SELECT count(*) FROM docs WHERE id=?", (ev["evidence_id"],)).fetchone()[0]
        check("new evidence indexed immediately by the store hook", n == 1)
        again = evidence.store_evidence("command", "manual", "10.0.0.5", {"command": ["echo"], "stdout": "zebracorn42"})
        check("duplicate artifact detected (content-addressed, same id, one doc)",
              again["evidence_id"] == ev["evidence_id"] and A.artifact_search("zebracorn42")["total"] == 1)
        evidence.update_finding(ids["finding"], verification_status="verified", note="confirmed manually via browser")
        r = A.artifact_search("confirmed manually")
        check("finding update re-indexed (notes searchable)", r["findings"] and r["findings"][0]["finding_id"] == ids["finding"])
        check("reclassification updates metadata", A.artifact_search("admin panel")["findings"][0]["verification_status"]
              == "verified")
        evidence.update_finding(ids["finding"], add_evidence_ids=[ids["dns"]])
        rel = A.artifact_related(ids["finding"], depth=1)
        check("linking to a finding updates relationships", any(n["id"] == ids["dns"] for n in rel["nodes"]))
        p = e.dir / "raw" / f"{ev['evidence_id']}.json"
        p.unlink()
        s = ai.sync()
        check("removed file -> index entry removed", s["removed"] == 1 and A.artifact_search("zebracorn42")["total"] == 0)
        check("removal recorded as integrity event", any(i["issue"] == "removed" for i in ai.integrity_issues()))
        before = A.artifact_search("samba")["total"]
        dbp = e.dir / "state" / "artifact_index.sqlite"
        for sfx in ("", "-wal", "-shm"):
            Path(str(dbp) + sfx).unlink(missing_ok=True)
        check("rebuild from filesystem after deletion", A.artifact_search("samba")["total"] == before)
        full = A.artifact_reindex(full=True)
        check("full reindex command", full["status"] == "ok" and full["indexed"] >= 5
              and A.artifact_search("samba")["total"] == before)
        dbp.write_bytes(b"this is not a database" * 100)
        for sfx in ("-wal", "-shm"):
            Path(str(dbp) + sfx).unlink(missing_ok=True)
        r = A.artifact_search("samba")
        check("corrupted index quarantined + rebuilt transparently", r["total"] == before
              and list((e.dir / "state").glob("corrupt-*artifact_index.sqlite")))
        t0 = time.monotonic()
        ai.sync()
        check("no-op sync is cheap", time.monotonic() - t0 < 1.0)


def test_isolation_and_concurrency():
    print("\n[engagement isolation & concurrent access]")
    tmp = tempfile.mkdtemp(prefix="ix-iso-")
    try:
        with engagement("eng-a", tmp=tmp) as a:
            evidence.store_evidence("command", "manual", "10.0.0.5", {"command": ["x"], "stdout": "alphaonlytoken"})
            A.artifact_search("alphaonlytoken")
        with engagement("eng-b", tmp=tmp) as b:
            check("other engagement cannot see A's artifacts", A.artifact_search("alphaonlytoken")["total"] == 0)
            for sfx in ("-wal", "-shm"):
                Path(str(b.dir / "state" / "artifact_index.sqlite") + sfx).unlink(missing_ok=True)
            for sfx in ("", "-wal"):  # copy the complete database (main file + WAL)
                src = Path(str(a.dir / "state" / "artifact_index.sqlite") + sfx)
                if src.exists():
                    shutil.copy(src, Path(str(b.dir / "state" / "artifact_index.sqlite") + sfx))
            check("foreign index copied into B is rejected + rebuilt", A.artifact_search("alphaonlytoken")["total"] == 0
                  and list((b.dir / "state").glob("corrupt-*")))
        env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "PENTEST_MCP_ENGAGEMENT": "eng-a"}
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(REPO)!r})
            import evidence, artifacts
            for i in range(25):
                evidence.store_evidence("command", "manual", "10.0.0.5",
                                        {{"command": ["x"], "stdout": f"concurrentmarker {{sys.argv[1]}} {{i}}"}})
                if i % 5 == 0:
                    artifacts.artifact_search("concurrentmarker")
        """)
        procs = [subprocess.Popen([sys.executable, "-c", code, f"p{i}"], env=env, stderr=subprocess.PIPE)
                 for i in range(4)]
        errs = [p.communicate(timeout=300)[1] for p in procs]
        check("4 concurrent writers/searchers succeed", all(p.returncode == 0 for p in procs), b"".join(errs)[-400:])
        with engagement("eng-a", tmp=tmp):
            r = A.artifact_search("concurrentmarker", limit=1)
            check("no lost documents under concurrency (100)", r["total"] == 100, str(r["total"]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_secrets_and_integrity():
    print("\n[secret exclusion, integrity verification, path safety]")
    with engagement() as e:
        secret = "Zq9SecretValue77"
        evidence.register_secret(secret)
        evidence.store_evidence("command", "manual", "10.0.0.5", {"command": ["x"], "stdout": f"login ok pw {secret}",
                                                                 "password": "PlainPw0rd55", "note": "visible text"})
        http = evidence.store_evidence("http", "http_probe", "http://10.0.0.5/", {
            "request": {"headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigSIGsig1"}},
            "response": {"status": 200, "body": "token=SuperTok3nValue&x=1"}})
        ai.sync()
        with sqlite3.connect(e.dir / "state" / "artifact_index.sqlite") as con:
            con.execute("CREATE VIRTUAL TABLE temp.v USING fts5vocab(main, fts, row)")
            terms = {r[0] for r in con.execute("SELECT term FROM temp.v")}
        check("registered secret not in the index vocabulary", secret.lower() not in terms)
        check("sensitive-key values (password) not indexed", "plainpw0rd55" not in terms)
        check("JWT / bearer not indexed", not any(t.startswith("eyj") for t in terms))
        check("key=value secrets not indexed", "supertok3nvalue" not in terms)
        check("ordinary text still indexed", "visible" in terms)
        ev_id = A.artifact_search("visible")["hits"][0]["id"]
        rd = A.artifact_read(ev_id)
        check("intact evidence read is verified", rd["integrity"] == "verified")
        p = e.dir / "raw" / f"{ev_id}.json"
        p.write_text(p.read_text().replace("login ok", "login OK"))
        r = _err(lambda: A.artifact_read(ev_id))
        check("single-byte modification -> read refused", r.get("status") == "error" and "integrity" in r["message"])
        r2 = A.artifact_read(ev_id, allow_unverified=True)
        check("explicit override marks the response", r2["integrity"] == "modified")
        ai.sync()
        check("modification recorded as integrity event", any(i["issue"] == "modified" for i in ai.integrity_issues()))
        check("modified doc flagged in search rows", A.artifact_search("visible")["hits"][0].get("integrity") == "modified")
        check("verification cache invalidated on change", ai.verify_evidence(ev_id)["status"] == "modified")
        fake = "ev-" + "a" * 16
        os.symlink("/etc/hostname", e.dir / "raw" / f"{fake}.json")
        check("symlinked evidence refused", _err(lambda: A.artifact_read(fake, allow_unverified=True)).get("status") == "error")
        ai.sync()
        check("symlink never indexed", not ai.get_docs([fake]))
        bad = "ev-" + "b" * 16
        (e.dir / "raw" / f"{bad}.json").write_text(json.dumps({"evidence_id": bad, "kind": "blob", "tool": "x",
                                                               "target": "x", "sha256": "b" * 64,
                                                               "blob_path": "/etc/passwd"}))
        r = _err(lambda: A.artifact_read(bad, field="blob", allow_unverified=True))
        check("blob path outside the engagement refused", r.get("status") == "error")
        check("path traversal id rejected", _err(lambda: A.artifact_read("ev-../../etc/passwd")).get("status") == "error")
        check("http evidence still readable and sanitized", "Bearer eyJ" not in json.dumps(
            A.artifact_read(http["evidence_id"], field="request.headers")))


def test_relations():
    print("\n[relationship intelligence]")
    with engagement() as e:
        ids = populate()
        rel = A.artifact_related(ids["finding"], depth=2)
        types = {n["doc_type"] for n in rel["nodes"]}
        check("finding -> evidence + hypothesis + run", {"evidence", "hypothesis", "run"} <= types, str(types))
        r2 = A.artifact_related(ids["nmap"]["ev"], depth=1)
        check("evidence -> producing run", any(n["id"] == ids["nmap"]["run_id"] for n in r2["nodes"]))
        r3 = A.artifact_related(ids["endpoint"], depth=1)
        check("endpoint -> HTTP evidence", any(n["id"] == ids["http"] for n in r3["nodes"]))
        r4 = A.artifact_related(ids["service"], depth=2)
        check("service -> runs", any(n["doc_type"] == "run" for n in r4["nodes"]) or r4["nodes"], json.dumps(r4)[:300])
        check("edges carry provenance types", all({"src", "rel", "dst"} == set(x) for x in rel["edges"]))
        check("compact (no content)", len(json.dumps(rel)) < 6000 and "stdout" not in json.dumps(rel))
        check("doc_types filter", all(n["doc_type"] == "evidence" for n in
                                      A.artifact_related(ids["finding"], doc_types=["evidence"])["nodes"]))
        md = A.artifact_metadata(ids["ffuf"])
        check("metadata references via index", ids["finding"] in md["references"]["findings"]
              and md["index"]["type"] == "web_directory_scan" and md["integrity"] == "verified")
        res = E.engagement_resume()
        check("resume artifact metadata comes from the index", all("type" in a for a in res["relevant_artifacts"]))


def test_scan_reuse():
    print("\n[P7 scan reuse cache — real SMTP emulator]")
    H, P = "127.0.0.1", SLAB.ports["smtp"]
    with engagement(scope=["10.0.0.5", "127.0.0.1"]) as e:  # v1.0.1: the lab must be in the CTF scope
        SLAB.clear()
        r1 = run(smtp.smtp_enum(H, P))
        n1 = len(SLAB.log.get("smtp", []))
        check("first run probes and is not cached", r1["status"] == "ran" and not r1.get("cached") and n1 > 0)
        r2 = run(smtp.smtp_enum(H, P))
        check("equivalent second run reused (no new traffic)", r2.get("cached") is True
              and len(SLAB.log.get("smtp", [])) == n1 and r2["cached_from_run"] == r1["run_id"])
        check("reused response keeps the useful summary", r2.get("banner") == r1.get("banner") and r2.get("service_id"))
        op = tracemod.get_event(r2["run_id"])
        check("hit traced as op pointing to the original run", op["kind"] == "op" and op["args"]["from_run"] == r1["run_id"])
        check("original artifact preserved", ai.verify_evidence(r1["evidence_refs"][0])["status"] == "verified")
        ex = [x for x in tracemod.list_events(tool="smtp_enum")]
        check("no duplicate trace events: 1 execution for the probe, 1 op for the reuse",
              sum(x["kind"] == "execution" for x in ex) == 1 and sum(x["kind"] == "op" for x in ex) == 1
              and len({x["run_id"] for x in ex}) == len(ex))
        r3 = run(smtp.smtp_enum(H, P, force=True))
        check("force=True re-probes", not r3.get("cached") and len(SLAB.log.get("smtp", [])) > n1)
        n3 = len(SLAB.log.get("smtp", []))
        r4 = run(smtp.smtp_enum(H, P, starttls=False))
        check("different args -> different fingerprint (miss)", not r4.get("cached") and len(SLAB.log["smtp"]) > n3)
        r5 = run(smtp.smtp_enum(H, P, max_age=0))
        check("max_age expiry -> miss", not r5.get("cached"))
        dead = 1  # closed port: unreachable
        run(smtp.smtp_enum(H, dead))
        r6 = run(smtp.smtp_enum(H, dead))
        check("failed/unreachable runs never cached", not r6.get("cached")
              and not any(x["target"] == f"{H}:{dead}" for x in scan_cache.entries()))
        s = metrics.metrics_summary()
        check("cache hits/misses in metrics", s["scan_cache"]["hits"] >= 1 and s["scan_cache"]["misses"] >= 3
              and s["efficiency"]["duplicate_scans_avoided"] >= 1)
        # evidence tampering invalidates the cache entry
        r7 = run(smtp.smtp_enum(H, P))
        assert r7.get("cached")
        evp = e.dir / "raw" / f"{r7['evidence_refs'][0]}.json"
        evp.write_text(evp.read_text().replace("220", "221", 1))
        r8 = run(smtp.smtp_enum(H, P))
        check("tampered original evidence -> cache entry rejected", not r8.get("cached"))
        r9 = run(smtp.smtp_enum(H, P))
        check("fresh entry stored after re-probe", r9.get("cached") is True)
        check("tampered evidence preserved (not overwritten silently)",
              list((e.dir / "raw" / "tampered").glob(f"{r7['evidence_refs'][0]}.*.json"))
              and (e.dir / "raw" / "tampered" / "incidents.ndjson").exists())
        check("genuine record restored under the original id", ai.verify_evidence(r7["evidence_refs"][0])["status"]
              == "verified")
        # scope change invalidates
        set_config(get_config().with_overrides(scope=["127.0.0.0/8"], scope_owner="ix"))
        r10 = run(smtp.smtp_enum(H, P))
        check("scope hash change -> miss (no reuse across scope versions)", not r10.get("cached"))
        # scope re-validated before reuse: now deny the host
        set_config(get_config().with_overrides(mode="bugbounty", scope=["10.9.9.0/24"], scope_owner="ix"))
        r11 = run(smtp.smtp_enum(H, P))
        check("scope gate runs before the cache (denied, no reuse)", r11["status"] == "denied" and not r11.get("cached"))
        k1 = inventory.cache_key("web_dir_scan", "http://x/", {"wordlist": None})
        set_config(get_config().with_overrides(scope=["10.8.8.0/24"], scope_owner="ix"))
        k2 = inventory.cache_key("web_dir_scan", "http://x/", {"wordlist": None})
        check("P6 web cache uses the same fingerprint (scope-sensitive)", k1 != k2)
        a, _ = scan_cache.fingerprint("smb_enum", "h:445", {"username": "u"}, secrets=("pw1",))
        b, _ = scan_cache.fingerprint("smb_enum", "h:445", {"username": "u"}, secrets=("pw2",))
        _, comp = scan_cache.fingerprint("smb_enum", "h:445", {"username": "u"}, secrets=("pw1",))
        check("credentials change the fingerprint but are never stored", a != b and "pw1" not in json.dumps(comp))
        m1, _ = scan_cache.fingerprint("ssh_enum", "h:22", {"keyscan": True}, port=22)
        set_config(get_config().with_overrides(mode="ctf"))
        m2, _ = scan_cache.fingerprint("ssh_enum", "h:22", {"keyscan": True}, port=22)
        check("mode change -> different fingerprint", m1 != m2)
        p1, _ = scan_cache.fingerprint("ssh_enum", "h:22", {"keyscan": True}, port=22)
        p2, _ = scan_cache.fingerprint("ssh_enum", "h:2222", {"keyscan": True}, port=2222)
        check("port/target change -> different fingerprint", p1 != p2)
        scan_cache._bin_cache["ssh-keyscan"] = "old-binary"
        b1, _ = scan_cache.fingerprint("ssh_enum", "h:22", {}, binaries=("ssh-keyscan",))
        scan_cache._bin_cache["ssh-keyscan"] = "upgraded-binary"
        b2, _ = scan_cache.fingerprint("ssh_enum", "h:22", {}, binaries=("ssh-keyscan",))
        scan_cache._bin_cache.pop("ssh-keyscan", None)
        check("tool binary version change -> different fingerprint", b1 != b2)
        v1, _ = scan_cache.fingerprint("smtp_enum", "h:25", {"observe": True, "timeout": 5})
        v2, _ = scan_cache.fingerprint("smtp_enum", "h:25", {"observe": False, "timeout": 50})
        check("volatile args (observe/timeout) do not split the cache", v1 == v2)
        wl = Path(e.tmp) / "wl.txt"
        wl.write_text("a\nb\n")
        w1, _ = scan_cache.fingerprint("web_dir_scan", "http://x/", {"wordlist": str(wl)}, wordlist=str(wl))
        time.sleep(0.01)
        wl.write_text("a\nb\nc\n")
        w2, _ = scan_cache.fingerprint("web_dir_scan", "http://x/", {"wordlist": str(wl)}, wordlist=str(wl))
        check("wordlist content hash in fingerprint", w1 != w2)
    with engagement("other") as e2:
        r = run(smtp.smtp_enum(H, P))
        check("no reuse across engagements", not r.get("cached"))


def test_metrics_and_interfaces():
    print("\n[metrics integration & MCP / CLI / standalone consistency]")
    tmp = tempfile.mkdtemp(prefix="ix-if-")
    try:
        with engagement("ifc", tmp=tmp) as e:
            ids = populate()
            A.artifact_search("samba")
            A.artifact_read(ids["dns"])
            mev = [json.loads(x) for x in (e.dir / "metrics" / "events.ndjson").read_text().splitlines()]
            kinds = {x["event"] for x in mev}
            check("search/read/index events recorded", {"artifact_search", "artifact_read", "artifact_index"} <= kinds)
            check("bytes read vs returned recorded", any(x["event"] == "artifact_read" and x.get("bytes_returned")
                                                         for x in mev))
            hist = A.artifact_search_history()["searches"]
            check("search history (redacted) available", hist and hist[0]["query"] == "samba")
            import server
            mcp_r = asyncio.run(server.mcp.call_tool("artifact_search", {"query": "samba"}))
            mcp_ids = sorted(h["id"] for h in json.loads(mcp_r.content[0].text)["hits"])
            names = {t.name for t in asyncio.run(server.mcp.list_tools())}
            check("new MCP tools exposed", {"artifact_related", "artifact_reindex", "artifact_search_history"} <= names)
            lib_ids = sorted(h["id"] for h in A.artifact_search("samba")["hits"])
        env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "PENTEST_MCP_ENGAGEMENT": "ifc"}
        cli = json.loads(subprocess.run([sys.executable, str(REPO / "cli.py"), "artifact", "search", "samba"], env=env,
                                        capture_output=True, text=True, timeout=120).stdout)
        scr = json.loads(subprocess.run([sys.executable, str(REPO / "scripts/artifacts/artifact_search.py"), "samba"],
                                        env=env, capture_output=True, text=True, timeout=120).stdout)
        check("MCP == CLI == script == library", mcp_ids == lib_ids == sorted(h["id"] for h in cli["hits"])
              == sorted(h["id"] for h in scr["hits"]))
        rel = json.loads(subprocess.run([sys.executable, str(REPO / "scripts/artifacts/artifact_related.py"),
                                         ids["finding"]], env=env, capture_output=True, text=True, timeout=120).stdout)
        check("related via standalone script", rel["status"] == "ok" and rel["nodes"])
        rx = json.loads(subprocess.run([sys.executable, str(REPO / "cli.py"), "artifact", "reindex", "--full"], env=env,
                                       capture_output=True, text=True, timeout=120).stdout)
        check("reindex via CLI", rx["status"] == "ok" and rx["docs"] > 5)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_scale():
    print("\n[scale]")
    with engagement() as e:
        t0 = time.monotonic()
        for i in range(1500):
            evidence.store_evidence("command", "bulk", f"10.0.{i // 250}.{i % 250}",
                                    {"command": ["x"], "stdout": f"host {i} service http title page{i} " + "lorem " * 50})
        t_store = time.monotonic() - t0
        t0 = time.monotonic()
        r = A.artifact_search("page777")
        t_search = time.monotonic() - t0
        t0 = time.monotonic()
        A.artifact_search("lorem", limit=20)
        t_broad = time.monotonic() - t0
        print(f"    1500 evidence: store+index {t_store:.1f}s, exact search {t_search * 1000:.0f} ms, "
              f"broad search {t_broad * 1000:.0f} ms, db {ai.stats()['db_bytes']} B")
        check("exact search at 1500 docs < 1 s", r["total"] == 1 and t_search < 1.0)
        check("broad search returns a bounded page < 1.5 s", t_broad < 1.5)


def main():
    global SLAB
    print("=" * 70)
    print("Step 4: artifact index & scan reuse tests")
    print("=" * 70)
    SLAB = Lab()
    SLAB.start_emulators()
    try:
        for t in [test_fts_and_indexing, test_ranking_filters_pagination, test_incremental,
                  test_isolation_and_concurrency, test_secrets_and_integrity, test_relations, test_scan_reuse,
                  test_metrics_and_interfaces, test_scale]:
            try:
                t()
            except Exception as e:  # noqa: BLE001
                FAIL.append(t.__name__)
                import traceback
                traceback.print_exc()
                print(f"  [FAIL] {t.__name__} raised: {e!r}")
    finally:
        SLAB.stop()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
