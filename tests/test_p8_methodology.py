#!/usr/bin/env python3
"""P8 methodology & skill engine tests (self-contained; no pytest)."""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import yaml

import evidence
import inventory
import methodology as m
import service_inventory as si
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, set_config

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, mode="ctf", scope=None, target="10.0.0.5"):
        self.mode, self.scope, self.target = mode, scope, target

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="p8-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        if self.mode == "ctf" or self.scope:
            sessionmod.session_start("p8", self.target, scope=self.scope)
        else:  # bugbounty without scope: session_start refuses -> create engagement dir only
            sessionmod.set_current_engagement("p8")
        return Path(self.tmp) / "p8"

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def scan(text, run="run-scan-1"):
    si.ingest(si.parse_nmap_text(text), "scan_quick", run, None)


def ids(recs):
    return [r["id"] for r in recs]


LAB_SCAN = ("Nmap scan report for 10.0.0.5\n445/tcp open  microsoft-ds Samba smbd 4\n80/tcp open  http Apache httpd 2.4.41\n"
            "389/tcp open  ldap\n22/tcp open  ssh OpenSSH 8.2p1 Ubuntu\n")


# ====================================================================== parsing & validation


def test_catalog_validation():
    print("\n[skill parsing & validation]")
    v = m.validate_all()
    check("shipped catalog validates (0 errors, 0 warnings)", v["ok"] and v["errors"] == 0 and v["warnings"] == 0,
          json.dumps({k: i for k, i in v["skills"].items() if i})[:400])
    cat = m.load_catalog()
    check("catalog covers all required directories",
          {"ctf/initial-recon", "ctf/linux", "ctf/windows", "ctf/network", "ctf/web", "ctf/active-directory",
           "ctf/privilege-enumeration", "bugbounty/reconnaissance", "bugbounty/web", "bugbounty/api",
           "bugbounty/authentication", "bugbounty/authorization", "bugbounty/business-logic",
           "bugbounty/input-validation", "bugbounty/reporting"} <= {"/".join(s["path"].split("/")[:2]) for s in cat["skills"]})
    check("9 decision trees", {t["id"] for t in cat["trees"]} == {
        "tree.initial-recon", "tree.network-services", "tree.web-enumeration", "tree.authentication",
        "tree.authorization", "tree.api-testing", "tree.active-directory", "tree.vulnerability-verification",
        "tree.finding-documentation"})
    _, skills, _ = m._load_all()
    req = {"id", "name", "description", "modes", "prerequisites", "target_types", "scope_requirements",
           "mcp_tools", "follow_up", "risk_level", "sources", "license"}
    check("every skill has all required fields", all(req <= set(s["meta"]) for s in skills.values()))
    check("every skill has all required sections", all(all(s["sections"].get(x) for x in m.REQUIRED_SECTIONS)
                                                       for s in skills.values()))
    check("every SKILL.md within the 4 KB budget", all(s["bytes"] <= 4096 for s in skills.values()),
          str(max(s["bytes"] for s in skills.values())))
    check("every source has version + https URL", all(src.get("version") and src["url"].startswith("https://")
                                                       for s in skills.values() for src in s["meta"]["sources"]))
    check("OWASP-citing skills declare CC-BY-SA-4.0", all(
        s["meta"]["license"]["spdx"] == "CC-BY-SA-4.0" for s in skills.values()
        if any(src["id"].startswith("owasp") for src in s["meta"]["sources"])))
    import server
    tools = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("KNOWN_TOOLS exist in the MCP server (opt-in groups excluded)",
          m.KNOWN_TOOLS - m.OPTIONAL_TOOLS <= tools, str(m.KNOWN_TOOLS - m.OPTIONAL_TOOLS - tools))
    check("opt-in methodology tools are real optional server tools (v1.0.1: local shell is opt-in)",
          m.OPTIONAL_TOOLS <= set(server.OPTIONAL_TOOLS) and not (m.OPTIONAL_TOOLS & tools))
    banned = re.compile(r"(?i)\b(sqlmap|hydra|medusa|msfconsole|metasploit|crackmapexec|kerbrute|hashcat|john the)\b")
    text = "".join(p.read_text() for p in (REPO / "methodology").rglob("*") if p.is_file())
    check("no exploitation/brute-force tooling referenced in methodology", not banned.search(text),
          str(banned.search(text)))
    check("no HTB/platform content in the knowledge base", not re.search(r"(?i)hackthebox|HTB\{|tryhackme|writeup", text))


def _mini_root(tmp: Path, skills: dict, catalog_extra=None):
    """Build a throwaway methodology root reusing the real schema."""
    (tmp / "schemas").mkdir(parents=True)
    shutil.copy(REPO / "methodology/schemas/skill.schema.json", tmp / "schemas/skill.schema.json")
    entries = []
    for path, text in skills.items():
        d = tmp / path
        d.mkdir(parents=True)
        if text is not None:
            (d / "SKILL.md").write_text(text)
        fm_id = re.search(r"^id: (\S+)", text or "", re.M)
        entries.append({"id": fm_id.group(1) if fm_id else path.replace("/", "."), "path": path,
                        "category": path.split("/")[1], "modes": [path.split("/")[0]]})
    cat = {"source_registry": {"owasp-wstg": {"current": "4.2"}}, "skills": entries, "trees": []}
    cat.update(catalog_extra or {})
    (tmp / "catalog.yaml").write_text(yaml.safe_dump(cat))
    return tmp


def _skill_text(**over):
    good = (REPO / "methodology/ctf/network/ftp-enumeration/SKILL.md").read_text()
    meta, body = m._split_frontmatter(good)
    meta = json.loads(json.dumps(meta, default=str))
    meta.update(over.pop("meta", {}))
    for k in over.pop("drop", []):
        meta.pop(k, None)
    body = over.pop("body", body)
    return "---\n" + yaml.safe_dump(meta, sort_keys=False) + "---\n\n" + body


def test_invalid_missing_outdated():
    print("\n[invalid, missing and outdated skills]")
    tmp = Path(tempfile.mkdtemp(prefix="p8root-"))
    orig_root = m.ROOT
    try:
        root = _mini_root(tmp, {
            "ctf/network/ftp-enumeration": _skill_text(),
            "ctf/network/bad-mode": _skill_text(meta={"id": "ctf.network.bad-mode", "modes": ["bugbounty"]}),
            "ctf/network/bad-tool": _skill_text(meta={"id": "ctf.network.bad-tool", "mcp_tools": ["sqlmap_run"]}),
            "ctf/network/no-section": _skill_text(meta={"id": "ctf.network.no-section"},
                                                  body="## Objectives\nx\n"),
            "ctf/network/too-big": _skill_text(meta={"id": "ctf.network.too-big"},
                                               body=_skill_text().split("---\n\n", 1)[1] + "x" * 4000),
            "ctf/network/no-license": _skill_text(meta={"id": "ctf.network.no-license"}, drop=["license"]),
            "ctf/network/old-review": _skill_text(meta={"id": "ctf.network.old-review", "last_reviewed": "2020-01-01"}),
            "ctf/network/old-source": _skill_text(meta={"id": "ctf.network.old-source", "sources": [
                {"id": "owasp-wstg", "title": "WSTG", "version": "4.1", "url": "https://owasp.org/"}]}),
            "ctf/network/missing": None,
        })
        (root / "ctf/network/stray").mkdir(parents=True)
        (root / "ctf/network/stray/SKILL.md").write_text(_skill_text(meta={"id": "ctf.network.stray"}))
        v = m.validate_all(root, today=date(2026, 11, 30))
        codes = {k: {i["code"] for i in v["skills"].get(k, [])} for k in v["skills"]}
        check("valid skill passes (follow-ups outside the mini catalog only warn)",
              codes["ctf.network.ftp-enumeration"] <= {"follow-up"}, str(codes["ctf.network.ftp-enumeration"]))
        check("mode separation enforced", "mode-separation" in codes["ctf.network.bad-mode"])
        check("non-enumeration tool rejected", "tool" in codes["ctf.network.bad-tool"])
        check("missing sections rejected", "section" in codes["ctf.network.no-section"])
        check("size budget enforced", "size" in codes["ctf.network.too-big"])
        check("missing license rejected by schema", "schema" in codes["ctf.network.no-license"])
        check("outdated review flagged", "outdated-review" in codes["ctf.network.old-review"])
        check("outdated source version flagged", "outdated-source" in codes["ctf.network.old-source"])
        probs = {(p["problem"], p.get("path", "")) for p in v["problems"]}
        check("missing skill file reported", any(p == "missing" for p, _ in probs))
        check("uncatalogued skill reported", any(p == "uncatalogued" and "stray" in path for p, path in probs))
        check("overall result not ok", v["ok"] is False and v["errors"] >= 5)
        m.ROOT = root
        with engagement():
            r = m.methodology_show("ctf.network.missing")
            check("show() on catalogued-but-missing skill explains", r["status"] == "error" and "missing" in r["message"])
            lst = m.methodology_list()
            check("list() surfaces missing skills", any(p["problem"] == "missing" for p in lst["problems"]))
    finally:
        m.ROOT = orig_root
        shutil.rmtree(tmp, ignore_errors=True)


# ====================================================================== selection & recommendations


def test_mode_selection():
    print("\n[mode-specific skill selection]")
    with engagement():
        lst = m.methodology_list()
        check("CTF mode lists only CTF skills", lst["count"] > 0 and all(r["modes"] == ["ctf"] for r in lst["skills"]))
        scan(LAB_SCAN)
        nxt = m.methodology_next(limit=50)
        check("CTF recommendations never include bug-bounty skills",
              all(i.startswith("ctf.") for i in ids(nxt["recommendations"])))
        t = m.methodology_next(tree="tree.authentication")
        check("bug-bounty-only tree refused in CTF mode", t["status"] == "error")
        both = m.methodology_list(mode="all")
        check("explicit mode='all' browses both (read-only)", {"ctf", "bugbounty"} <= {r["modes"][0] for r in both["skills"]})
    with engagement(mode="bugbounty", scope=["10.0.0.0/24", "example.com"]):
        lst = m.methodology_list()
        check("bug-bounty mode lists only bug-bounty skills", all(r["modes"] == ["bugbounty"] for r in lst["skills"]))
        scan(LAB_SCAN)
        nxt = m.methodology_next(limit=50)
        check("bug-bounty recommendations never include CTF skills",
              all(i.startswith("bugbounty.") for i in ids(nxt["recommendations"])))


def test_context_recommendations():
    print("\n[context-aware recommendations]")
    with engagement() as base:
        first = m.methodology_next()
        check("fresh engagement -> port scan first", ids(first["recommendations"]) == ["ctf.initial-recon.port-scan"],
              str(ids(first["recommendations"])))
        scan(LAB_SCAN)
        nxt = m.methodology_next(limit=20)
        rec = {r["id"]: r for r in nxt["recommendations"]}
        check("open TCP 445 -> SMB enumeration", "ctf.network.smb-enumeration" in rec
              and any("445" in w for w in rec["ctf.network.smb-enumeration"]["why"]))
        check("open HTTP -> web technology/endpoint discovery",
              {"http_probe", "sitemap_build", "web_dir_scan"} <= {a["tool"] for a in rec["ctf.web.web-surface-mapping"]["actions"]})
        check("LDAP -> directory information gathering", "ctf.active-directory.ad-read-only-enumeration" in rec)
        check("unrelated services not recommended (no FTP/SNMP/SMTP/RDP/DNS)",
              not {"ctf.network.ftp-enumeration", "ctf.network.snmp-enumeration", "ctf.network.smtp-enumeration",
                   "ctf.network.rdp-enumeration", "ctf.network.dns-enumeration"} & set(rec))
        check("Samba is not mistaken for Windows", "ctf.windows.windows-host-enumeration" not in rec)
        check("suggested calls filled with real target data",
              rec["ctf.network.smb-enumeration"]["actions"][0]["suggested_call"] == "smb_enum(host='10.0.0.5', port=445)")
        check("every recommendation: executed=False, requires_decision=True",
              all(r["executed"] is False and r["requires_decision"] for r in nxt["recommendations"]))
        check("methodology_next executes nothing", not [e for e in tracemod.list_events() if e.get("kind") == "execution"])
    with engagement(mode="bugbounty", scope=["app.example.com"]):
        inventory.upsert_discoveries([
            {"normalized_url": "https://app.example.com/login", "origin": "https://app.example.com", "host": "app.example.com",
             "scheme": "https", "port": 443, "method": "POST", "path": "/login", "path_template": "/login",
             "query_params": {}, "path_params": [], "form_params": {"username": "", "password": "<redacted>"},
             "scope_status": "in_scope", "source": "crawl", "kind": "form"},
            {"normalized_url": "https://app.example.com/api/v1/users/12", "origin": "https://app.example.com",
             "host": "app.example.com", "scheme": "https", "port": 443, "method": "GET", "path": "/api/v1/users/12",
             "path_template": "/api/v1/users/{users_id}", "query_params": {}, "path_params": ["users_id"],
             "form_params": {}, "scope_status": "in_scope", "source": "js", "kind": "endpoint"}], "sitemap_build")
        nxt = m.methodology_next(limit=20)
        rec = {r["id"]: r for r in nxt["recommendations"]}
        check("auth endpoint -> authentication checklist", "bugbounty.authentication.authentication-testing" in rec
              and any("/login" in w for w in rec["bugbounty.authentication.authentication-testing"]["why"]))
        check("ID-bearing endpoint -> authorization checklist", "bugbounty.authorization.authorization-testing" in rec)
        check("API endpoint -> API Top 10 review", "bugbounty.api.api-security-review" in rec)
        check("manual prerequisites surface as needs_confirmation",
              rec["bugbounty.authorization.authorization-testing"]["needs_confirmation"])
        check("no SMB/AD skills without such services", not any("smb" in i or "active-directory" in i for i in rec))


def test_prerequisites():
    print("\n[prerequisite handling]")
    with engagement(mode="bugbounty", scope=["10.0.0.5/32"]):
        scan("Nmap scan report for 10.0.0.5\n80/tcp open http nginx\n")
        nxt = m.methodology_next(limit=20)
        miss = {p["id"]: p["missing"] for p in nxt["missing_prerequisites"]}
        check("configuration review blocked until fingerprinting ran", "bugbounty.web.configuration-review" in miss
              and "fingerprinted" in miss["bugbounty.web.configuration-review"][0])
        tracemod.finalize_tool("http_probe", "http://10.0.0.5/", {}, {"status": "ran", "result": {
            "cmd": ["httpx"], "returncode": 0, "stdout": "ok"}})
        nxt = m.methodology_next(limit=20)
        check("prerequisite met -> recommended", "bugbounty.web.configuration-review" in ids(nxt["recommendations"]))
        web = next(r for r in nxt["recommendations"] if r["id"] == "bugbounty.web.web-surface-mapping")
        probe = next(a for a in web["actions"] if a["tool"] == "http_probe")
        check("existing artifacts surfaced instead of blind re-run", probe.get("existing_artifacts")
              and "re-run" in probe.get("advice", ""))


def test_scope_awareness():
    print("\n[scope-aware recommendations]")
    with engagement(mode="bugbounty", scope=None):
        scan(LAB_SCAN)
        nxt = m.methodology_next(limit=20)
        check("no bug-bounty scope -> only scope review recommended",
              ids(nxt["recommendations"]) == ["bugbounty.reconnaissance.scope-review"], str(ids(nxt["recommendations"])))
        check("other relevant skills blocked fail-closed",
              any("fail-closed" in b["reason"] for b in nxt["blocked"]), str(nxt["blocked"]))
    with engagement(mode="bugbounty", scope=["10.0.0.5/32"]):
        scan("Nmap scan report for 10.0.0.5\n80/tcp open http nginx\nNmap scan report for 10.9.9.9\n443/tcp open https nginx\n")
        nxt = m.methodology_next(limit=20)
        web = next(r for r in nxt["recommendations"] if r["id"] == "bugbounty.web.web-surface-mapping")
        calls = " ".join(a["suggested_call"] for a in web["actions"])
        check("in-scope target recommended", "10.0.0.5" in calls)
        check("out-of-scope target never recommended", "10.9.9.9" not in json.dumps(nxt["recommendations"]))
    with engagement(mode="bugbounty", scope=["10.0.0.5/32"]):
        scan("Nmap scan report for 10.9.9.9\n443/tcp open https nginx\n")
        nxt = m.methodology_next(limit=20)
        check("skill relevant only to out-of-scope targets is excluded, not recommended",
              "bugbounty.web.web-surface-mapping" not in ids(nxt["recommendations"])
              and any(o["id"] == "bugbounty.web.web-surface-mapping" for o in nxt["excluded_out_of_scope"]))


def test_decision_trees():
    print("\n[decision tree traversal]")
    with engagement():
        t0 = m.methodology_next(tree="tree.initial-recon")
        check("initial recon: unscanned target -> port scan", any(r["id"] == "ctf.initial-recon.port-scan"
                                                                   for r in t0["recommended_skills"]))
        scan(LAB_SCAN)
        tracemod.finalize_tool("scan_quick", "10.0.0.5", {}, {"status": "ran", "result": {"cmd": ["nmap"],
                                                                                           "returncode": 0, "stdout": ""}})
        t1 = m.methodology_next(tree="tree.initial-recon")
        nodes = [p["node"] for p in t1["path"]]
        check("traversal follows 'next' edges", nodes[:3] == ["start", "scanned", "assets"], str(nodes))
        check("every taken branch explains why", all(t.get("why") for p in t1["path"] for t in p["taken"]))
        net = m.methodology_next(tree="tree.network-services")
        taken = net["path"][0]["taken"]
        check("branch evidence cites the real service", any("445" in e for t in taken for e in t["evidence"]))
        check("tree recommendations: SMB + SSH, not FTP", {"ctf.network.smb-enumeration", "ctf.network.ssh-enumeration"}
              <= {r["id"] for r in net["recommended_skills"]} and "ctf.network.ftp-enumeration" not in
              {r["id"] for r in net["recommended_skills"]})
        evidence.add_finding("SMB share \\\\10.0.0.5\\public readable (anonymous)", "10.0.0.5:445", tool="smb_enum")
        net2 = m.methodology_next(tree="tree.network-services")
        check("finding-dependent node reached", any(p["node"] == "smb" and p["taken"] for p in net2["path"]))
        ad = m.methodology_next(tree="tree.active-directory")
        check("AD tree: RootDSE first when ldap_enum not run", any(t.get("suggested_tool") == "ldap_enum"
                                                                   for p in ad["path"] for t in p["taken"]))
        vv = m.methodology_next(tree="tree.vulnerability-verification")
        check("verification tree routes service findings to finding_verify",
              any(t.get("suggested_tool") == "finding_verify" for p in vv["path"] for t in p["taken"]))
        check("tree output: nothing executed", vv["executed"] is False)
    with engagement(mode="bugbounty", scope=["app.example.com"]):
        inventory.upsert_discoveries([{"normalized_url": "https://app.example.com/api/orders/7",
            "origin": "https://app.example.com", "host": "app.example.com", "scheme": "https", "port": 443,
            "method": "GET", "path": "/api/orders/7", "path_template": "/api/orders/{orders_id}", "query_params": {},
            "path_params": ["orders_id"], "form_params": {}, "scope_status": "in_scope", "source": "js",
            "kind": "endpoint"}], "sitemap_build")
        az = m.methodology_next(tree="tree.authorization")
        acc = next((p for p in az["path"] if p["node"] == "accounts"), None)
        check("manual branch reached and flagged needs_confirmation",
              acc is not None and acc["taken"] and acc["taken"][0]["needs_confirmation"] is True, json.dumps(az["path"])[:300])
    with engagement():
        w = m.methodology_next(tree="tree.web-enumeration")
        check("default branch explains non-applicability", w["path"][0]["taken"][0].get("default"))


def test_progress_persistence_and_integration():
    print("\n[progress persistence, resume, P4/P5 integration]")
    with engagement() as base:
        scan(LAB_SCAN)
        out = tracemod.finalize_tool("smb_enum", "10.0.0.5:445", {}, {"status": "ran", "result": {
            "cmd": ["smbclient"], "returncode": 0, "stdout": "public"}})
        f = evidence.add_finding("SMB share readable", "10.0.0.5:445", tool="smb_enum")
        st = m.methodology_status(skill_id="ctf.network.smb-enumeration")
        row = st["skills"][0]
        check("derived activity from trace + findings", row["activity"]["tool_runs"] == 1
              and row["activity"]["related_findings"] == 1)
        # v1.0.1: progress is DERIVED from the successful run (the skill's only action)
        check("successful smb_enum on the target derives 'completed'", row["status"] == "completed"
              and row["status_source"] == "derived", str(row))
        r = m.methodology_mark("ctf.network.smb-enumeration", "in_progress", note="shares listed",
                               finding_ids=[f["finding_id"]], run_ids=[out["run_id"]])
        check("mark ok", r["status"] == "ok" and r["from"] == "not_started")
        check("mark recorded as P5 trace op with finding refs",
              any(e["tool"] == "methodology_mark" and f["finding_id"] in e.get("finding_refs", []) for e in tracemod.list_events()))
        check("finding back-linked to skill (P4)",
              "ctf.network.smb-enumeration" in evidence.get_finding(f["finding_id"]).get("methodology_refs", []))
        nxt = m.methodology_next(limit=20)
        check("derived completion is not recommended again (manual in_progress does not reopen it)",
              "ctf.network.smb-enumeration" not in ids(nxt["recommendations"]))
        m.methodology_mark("ctf.network.ssh-enumeration", "in_progress", note="started by hand")
        nxt = m.methodology_next(limit=20)
        sshr = next(x for x in nxt["recommendations"] if x["id"] == "ctf.network.ssh-enumeration")
        check("in-progress skills boosted", sshr["status"] == "in_progress")
        m.methodology_mark("ctf.network.smb-enumeration", "completed", note="done")
        m.methodology_mark("ctf.network.ssh-enumeration", "not_applicable", note="no time")
        m.methodology_mark("ctf.active-directory.ad-read-only-enumeration", "blocked", note="waiting for creds")
        nxt = m.methodology_next(limit=20)
        check("completed / not_applicable skills drop out", not {"ctf.network.smb-enumeration",
                                                                 "ctf.network.ssh-enumeration"} & set(ids(nxt["recommendations"])))
        check("blocked skill reported with its note", any(b["id"] == "ctf.active-directory.ad-read-only-enumeration"
                                                          and b["reason"] == "waiting for creds" for b in nxt["blocked"]))
        check("invalid status rejected", m.methodology_mark("ctf.network.smb-enumeration", "done")["status"] == "error")
        check("unknown skill rejected", m.methodology_mark("ctf.nope.x", "completed")["status"] == "error")
        check("unknown finding rejected", m.methodology_mark("ctf.network.smb-enumeration", "completed",
                                                             finding_ids=["fnd-000000000000"])["status"] == "error")
        hist = m.methodology_status(skill_id="ctf.network.smb-enumeration")["skills"][0]["history"]
        check("status history kept", [h["to"] for h in hist] == ["in_progress", "completed"])
        prog = tracemod.progress()
        check("P5 progress includes methodology counts", prog["methodology"]["counts"]["completed"] == 1
              and prog["methodology"]["counts"]["blocked"] == 1)
        m.methodology_mark("ctf.web.web-surface-mapping", "in_progress")
        res = tracemod.resume()
        check("resume points at in-progress methodology",
              any("ctf.web.web-surface-mapping" in s for s in res["suggested_next_angles"]))
        # persistence across processes / sessions (new interpreter via the CLI)
        env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": str(base.parent)}
        c = subprocess.run([sys.executable, str(REPO / "cli.py"), "methodology", "status", "--skill",
                            "ctf.network.smb-enumeration"], env=env, capture_output=True, text=True, timeout=60)
        out = json.loads(c.stdout)
        check("progress persists across processes", out["skills"][0]["status"] == "completed", c.stderr[-200:])
        sessionmod.session_start("other", "10.0.0.9")
        check("other engagement has independent progress", m.load_status() == {})
        sessionmod.session_start("p8", "10.0.0.5")
        check("resuming the engagement restores progress",
              m.load_status()["ctf.network.smb-enumeration"]["status"] == "completed")


def test_disclosure_and_metrics():
    print("\n[progressive disclosure & context metrics]")
    with engagement() as base:
        lst = m.methodology_list()
        check("L1 list is compact (< 6 KB)", len(json.dumps(lst)) < 6000, str(len(json.dumps(lst))))
        check("L1 rows carry no skill bodies", all("body" not in r for r in lst["skills"]))
        sk = m.methodology_show("ctf.network.smb-enumeration")
        check("L2 show returns one SKILL.md", sk["type"] == "skill" and sk["bytes"] <= 4096 and "## Objectives" in sk["body"])
        sec = m.methodology_show("ctf.network.smb-enumeration", section="Evidence requirements")
        check("section-level read", sec["type"] == "skill_section" and len(sec["text"]) < 600)
        ref = m.methodology_show("bugbounty.authorization.authorization-testing", reference="differential-testing.md",
                                 limit=300)
        check("L3 reference paginated", ref["type"] == "reference" and len(ref["text"]) == 300 and ref["next_offset"] == 300)
        check("references listed, not inlined", "differential-testing.md" in m.methodology_show(
            "bugbounty.authorization.authorization-testing")["references"])
        tree = m.methodology_show("tree.network-services")
        check("tree viewable", tree["type"] == "tree" and tree["tree"]["root"] == "services")
        mets = [json.loads(l) for l in (base / "metrics" / "events.ndjson").read_text().splitlines()]
        kinds = {x["kind"] for x in mets if x["event"] == "methodology_load"}
        check("context bytes metered per kind", {"skill", "section", "reference", "tree"} <= kinds, str(kinds))


def test_interfaces():
    print("\n[interfaces: MCP, CLI, scripts]")
    import server
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("5 methodology MCP tools", {"methodology_list", "methodology_show", "methodology_next",
                                      "methodology_status", "methodology_mark"} <= names)
    tmp = tempfile.mkdtemp(prefix="p8cli-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    try:
        subprocess.run([sys.executable, str(REPO / "cli.py"), "session-start", "cli", "10.0.0.7"], env=env,
                       capture_output=True, timeout=60)
        c = subprocess.run([sys.executable, str(REPO / "cli.py"), "methodology", "next"], env=env,
                           capture_output=True, text=True, timeout=60)
        check("CLI methodology next", c.returncode == 0 and json.loads(c.stdout)["recommendations"][0]["id"]
              == "ctf.initial-recon.port-scan", c.stderr[-200:])
        s = subprocess.run([sys.executable, str(REPO / "scripts/methodology/methodology_mark.py"),
                            "ctf.initial-recon.port-scan", "completed", "--note", "scripted"], env=env,
                           capture_output=True, text=True, timeout=60)
        check("standalone script marks progress", s.returncode == 0 and json.loads(s.stdout)["to"] == "completed")
        v = subprocess.run([sys.executable, str(REPO / "cli.py"), "methodology", "validate"], env=env,
                           capture_output=True, text=True, timeout=60)
        check("CLI validate", v.returncode == 0 and json.loads(v.stdout)["ok"])
        bb = subprocess.run([sys.executable, str(REPO / "cli.py"), "--mode", "bugbounty", "methodology", "list"],
                            env=env, capture_output=True, text=True, timeout=60)
        check("global --mode respected by CLI list", all(r["modes"] == ["bugbounty"] for r in json.loads(bb.stdout)["skills"]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 70)
    print("P8 methodology & skill engine tests")
    print("=" * 70)
    for t in [test_catalog_validation, test_invalid_missing_outdated, test_mode_selection, test_context_recommendations,
              test_prerequisites, test_scope_awareness, test_decision_trees, test_progress_persistence_and_integration,
              test_disclosure_and_metrics, test_interfaces]:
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
