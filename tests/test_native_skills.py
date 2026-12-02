#!/usr/bin/env python3
"""Step 5 — native Claude Code skills, progressive disclosure, MCP metadata, HTB isolation (no pytest)."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import evidence
import inventory
import methodology as M
import metrics
import service_inventory as si
import session as sessionmod
import skills
import trace as tracemod
from config import load_config, set_config

PASS, FAIL, SKIP = [], [], []
NATIVE = ["engagement-manager", "ctf-investigator", "bugbounty-recon", "network-enumeration", "web-enumeration",
          "api-security", "active-directory", "finding-validation", "evidence-management", "reporting"]


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, name="sk", mode="ctf", scope=None, target="10.0.0.5", start=True):
        self.name, self.mode, self.scope, self.target, self.start = name, mode, scope, target, start

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="sk-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        os.environ.pop("PENTEST_MCP_ENGAGEMENT", None)
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        if self.start:
            sessionmod.session_start(self.name, self.target, scope=self.scope)
        self.dir = Path(self.tmp) / self.name
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def nmap(text):
    si.ingest(si.parse_nmap_text("Nmap scan report for 10.0.0.5\n" + text), "scan_quick", "run-x", None)
    return tracemod.finalize_tool("scan_quick", "10.0.0.5", {}, {"status": "ran", "result": {
        "cmd": ["nmap"], "returncode": 0, "stdout": text + "Nmap done"}})


def top(n=10):
    return [s["skill"] for s in skills.skill_suggest(limit=n)["suggestions"]]


def executions():
    return sum(1 for e in tracemod.list_events() if e.get("kind") == "execution")


# ====================================================================== discovery & metadata


def test_discovery_and_metadata():
    print("\n[native skill discovery & metadata]")
    v = skills.skills_validate()
    check("registry <-> SKILL.md <-> methodology catalog valid", v["status"] == "ok", json.dumps(v["problems"]))
    check("all 10 required native skills present", sorted(v["skills"]) == sorted(NATIVE))
    for name in NATIVE:
        sk = skills.parse_skill_file(REPO / ".claude" / "skills" / name / "SKILL.md")
        fm, body = sk["frontmatter"], sk["body"]
        desc = fm["description"]
        check(f"{name}: activation + exclusion conditions in description",
              ("Use when" in desc or "Use for" in desc or "Use in" in desc) and "Do NOT use" in desc)
        check(f"{name}: body within L2 budget ({sk['body_bytes']} B)", sk["body_bytes"] <= skills.BODY_BUDGET)
        need = ["skill_context(", "## Context needed", "## Workflow", "## Interpreting results",
                "## Evidence to keep", "## Stop / ask"]
        check(f"{name}: required sections", all(x in body for x in need), [x for x in need if x not in body])
    lst = skills.skills_list("ctf")["skills"]
    check("skills_list mode filter", {r["name"] for r in lst} >= {"ctf-investigator", "network-enumeration"}
          and "bugbounty-recon" not in {r["name"] for r in lst})
    md = (REPO / "CLAUDE.md").read_text()
    check("CLAUDE.md exists, < 3 KB", 0 < len(md.encode()) <= skills.CLAUDE_MD_BUDGET, str(len(md.encode())))
    for kw in ("ctf", "bugbounty", "fails closed", "skill_suggest", "artifact_search", "methodology_show",
               "Never spray"):
        check(f"CLAUDE.md covers {kw!r}", kw in md)


def test_invalid_and_missing():
    print("\n[missing skills & invalid metadata]")
    tmp = Path(tempfile.mkdtemp(prefix="skv-"))
    orig = (skills.SKILLS_DIR, skills.REGISTRY)
    try:
        shutil.copytree(REPO / ".claude" / "skills", tmp / "skills")
        shutil.copy(REPO / "methodology" / "native_skills.yaml", tmp / "reg.yaml")
        skills.SKILLS_DIR, skills.REGISTRY = tmp / "skills", tmp / "reg.yaml"
        (tmp / "skills" / "reporting" / "SKILL.md").unlink()
        (tmp / "skills" / "api-security" / "SKILL.md").write_text("no frontmatter here")
        (tmp / "skills" / "web-enumeration" / "SKILL.md").write_text(
            "---\nname: web-enum\ndescription: short\n---\nbody without the entry call\n")
        (tmp / "skills" / "active-directory" / "SKILL.md").write_text(
            "---\nname: active-directory\ndescription: [unclosed\n---\nx\n")
        big = "---\nname: reporting2\ndescription: " + "x" * 1100 + "\n---\n" + "y" * 5000
        (tmp / "skills" / "reporting2").mkdir()
        (tmp / "skills" / "reporting2" / "SKILL.md").write_text(big)
        reg = (tmp / "reg.yaml").read_text().replace("trees: [tree.finding-documentation]",
                                                     "trees: [tree.does-not-exist]")
        reg = reg.replace("methodology: [ctf.initial-recon.findings-tracking]\n    trees: []",
                          "methodology: [ctf.nope.missing]\n    trees: []")
        (tmp / "reg.yaml").write_text(reg + "  Bad_Name:\n    modes: [web]\n")
        probs = [f"{p['skill']}: {p['problem']}" for p in skills.skills_validate()["problems"]]
        joined = "\n".join(probs)
        for want in ("reporting: registered but SKILL.md missing", "api-security", "missing YAML frontmatter",
                     "web-enumeration: frontmatter name", "description missing or too short",
                     "does not start the workflow with skill_context", "invalid frontmatter YAML",
                     "reporting2: SKILL.md directory not in", "unknown tree tree.does-not-exist",
                     "unknown methodology id ctf.nope.missing", "invalid skill name", "unknown mode 'web'"):
            check(f"detects: {want}", want in joined, joined[:600])
        (tmp / "reg.yaml").write_text("skills: [this is not a mapping]")
        check("broken registry -> clean error", skills.skills_validate()["status"] == "error")
    finally:
        skills.SKILLS_DIR, skills.REGISTRY = orig
        shutil.rmtree(tmp, ignore_errors=True)
    with engagement():
        try:
            skills.skill_context("no-such-skill")
            ok = False
        except skills.SkillError as e:
            ok = "unknown native skill" in str(e)
        check("unknown skill name -> clear error", ok)


# ====================================================================== selection


def test_selection():
    print("\n[context-aware skill selection]")
    with engagement(start=False):
        r = skills.skill_suggest()
        check("no engagement -> engagement-manager first", r["suggestions"][0]["skill"] == "engagement-manager")
    with engagement():
        check("fresh CTF engagement -> port scan via network-enumeration/ctf-investigator",
              {"network-enumeration", "ctf-investigator"} <= set(top()))
        nmap("445/tcp open microsoft-ds Samba smbd\n")
        t = top()
        check("open TCP 445 -> network-enumeration (top)", t[0] == "network-enumeration", str(t))
        nm = next(s for s in skills.skill_suggest(limit=10)["suggestions"] if s["skill"] == "network-enumeration")
        check("reason cites the real service", any("445" in w["evidence"] for w in nm["why"]))
    with engagement():
        nmap("80/tcp open http nginx 1.18\n")
        check("open HTTP -> web-enumeration (top)", top()[0] == "web-enumeration", str(top()))
    with engagement():
        nmap("389/tcp open ldap\n88/tcp open kerberos-sec\n")
        s = skills.skill_suggest(limit=10)["suggestions"]
        ad = next((x for x in s if x["skill"] == "active-directory"), None)
        check("LDAP/Kerberos -> active-directory suggested", ad is not None
              and {"service_ldap", "service_kerberos"} <= {w["signal"] for w in ad["why"]})
    with engagement(mode="bugbounty", scope=["10.0.0.0/24"]):
        inventory.upsert_discoveries([{"normalized_url": "http://10.0.0.5/api/v1/users/{id}", "origin": "http://10.0.0.5",
                                       "host": "10.0.0.5", "scheme": "http", "port": 80, "method": "GET",
                                       "path": "/api/v1/users/1", "path_template": "/api/v1/users/{id}",
                                       "query_params": {}, "path_params": ["id"], "form_params": {},
                                       "scope_status": "in_scope", "source": "crawl"}], "sitemap_build")
        check("API endpoints -> api-security", "api-security" in top())
        evidence.store_evidence("http", "http_probe", "http://10.0.0.5/api/", {"response": {
            "headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlMTIz"}}})
        api = next(x for x in skills.skill_suggest(limit=10)["suggestions"] if x["skill"] == "api-security")
        check("JWT discovered -> api-security with jwt_seen", "jwt_seen" in {w["signal"] for w in api["why"]})
    with engagement():
        evidence.add_finding("Anonymous FTP login", "10.0.0.5:21", tool="ftp_enum")
        s = skills.skill_suggest(limit=10)["suggestions"]
        check("candidate finding -> finding-validation", any(x["skill"] == "finding-validation" for x in s))
        f = evidence.list_findings()[0]
        evidence.update_finding(f["finding_id"], verification_status="verified", note="reproduced")
        check("verified finding -> reporting", "reporting" in top())
        before = executions()
        for _ in range(3):
            skills.skill_suggest()
            skills.skill_context("finding-validation")
        check("selection never executes tools", executions() == before)


def test_mode_separation():
    print("\n[CTF / bug-bounty separation]")
    with engagement():
        nmap("389/tcp open ldap\n80/tcp open http\n")
        t = set(top())
        check("bug-bounty-only skills never suggested in CTF", "bugbounty-recon" not in t)
        c = skills.skill_context("api-security")
        ids = [m["id"] for m in c["methodology"]] + c.get("methodology_also_available", [])
        check("CTF api-security loads no bug-bounty methodology", not any(i.startswith("bugbounty.") for i in ids)
              and not any(t_.startswith("tree.api") for t_ in c["trees"]))
        r = skills.skill_context("bugbounty-recon")
        check("bug-bounty skill in CTF -> not_applicable", r["status"] == "not_applicable")
    with engagement(mode="bugbounty", scope=["10.0.0.0/24"]):
        nmap("389/tcp open ldap\n80/tcp open http\n")
        t = set(top())
        check("CTF-only skills never suggested in bug bounty",
              not t & {"ctf-investigator", "active-directory", "network-enumeration"})
        c = skills.skill_context("web-enumeration")
        ids = [m["id"] for m in c["methodology"]] + c.get("methodology_also_available", [])
        check("bug-bounty web-enumeration loads no CTF methodology", ids and not any(i.startswith("ctf.") for i in ids))
        check("AD skill in bug bounty -> not_applicable", skills.skill_context("active-directory")["status"]
              == "not_applicable")
    with engagement(mode="bugbounty", scope=None):
        r = skills.skill_suggest(limit=10)
        names = {s["skill"] for s in r["suggestions"]}
        check("bug bounty without scope fails closed (only scope/engagement skills)",
              names and names <= {"engagement-manager", "bugbounty-recon"} and "scope_missing" in r["signals"])


# ====================================================================== progressive disclosure & methodology


def test_progressive_and_methodology():
    print("\n[progressive loading & methodology-engine integration]")
    with engagement() as e:
        nmap("445/tcp open microsoft-ds Samba\n")
        c = skills.skill_context("network-enumeration")
        meth = [m["id"] for m in c["methodology"]]
        check("only signal-relevant methodology ids offered", "ctf.network.smb-enumeration" in meth
              and "ctf.network.ftp-enumeration" not in meth and "ctf.network.ftp-enumeration"
              in c["methodology_also_available"])
        check("L2 context is compact (< 3 KB) and contains no methodology bodies",
              len(json.dumps(c)) < 3072 and "## Objectives" not in json.dumps(c))
        nx = {r["id"] for r in M.methodology_next(limit=25, meter=False)["recommendations"]}
        check("next_steps come from methodology_next (no second engine)",
              c["next_steps"] and all(s["methodology"] in nx for s in c["next_steps"]))
        reg = skills.load_registry()
        ids, _ = skills._catalog_ids()
        check("registry references only catalog ids (methodology stays authoritative)",
              all(m in ids for ent in reg.values() for m in ent.get("methodology") or []))
        m0 = metrics.aggregate()["methodology"]["bytes"]
        check("skill_context loads no methodology bytes", m0 == 0)
        M.methodology_show("ctf.network.smb-enumeration", section="Evidence requirements")
        m1 = metrics.aggregate()["methodology"]["bytes"]
        total = sum(p.stat().st_size for p in (REPO / "methodology").rglob("SKILL.md"))
        check("L3 section load is a small fraction of all methodology", 0 < m1 < total * 0.05, f"{m1}/{total}")
    with engagement(mode="bugbounty", scope=["10.0.0.0/24"]):
        inventory.upsert_discoveries([{"normalized_url": "http://10.0.0.5/api/v1/x", "origin": "http://10.0.0.5",
                                       "host": "10.0.0.5", "scheme": "http", "port": 80, "method": "GET",
                                       "path": "/api/v1/x", "path_template": "/api/v1/x", "query_params": {},
                                       "path_params": [], "form_params": {}, "scope_status": "in_scope",
                                       "source": "crawl"}], "sitemap_build")
        c = skills.skill_context("api-security")
        refs = {m["id"]: m["references"] for m in c["methodology"]}
        api_refs = refs.get("bugbounty.api.api-security-review") or []
        check("API skill offers API references by name only (not content)",
              # native reference plus the on-demand ADAPT refs attached to this host (GraphQL, API misconfig);
              # all are short name/id strings (never inlined content), loaded only on demand.
              "api-top10-map.md" in api_refs
              and {"adapt:adapt.upstream-claude-bug-bounty.graphql-audit",
                   "adapt:adapt.upstream-claude-bug-bounty.web2-api-misconfig"} <= set(api_refs)
              and all(("\n" not in r and len(r) < 120) for r in api_refs), str(api_refs))
        check("no network/AD methodology for an API investigation",
              not any(i.startswith(("ctf.network", "ctf.active-directory")) for i in refs))


def test_reuse_before_rescan():
    print("\n[artifact retrieval before rescanning]")
    with engagement():
        r = nmap("445/tcp open microsoft-ds Samba\n")
        c = skills.skill_context("network-enumeration")
        reuse = c["reuse_first"].get("scan_quick")
        ev = tracemod.get_event(r["run_id"])["evidence_refs"][0]
        check("existing scan artifacts surfaced before any rescan", reuse and reuse["artifacts"] >= 1
              and ev in reuse["latest"])
        s = next(x for x in skills.skill_suggest(limit=10)["suggestions"] if x["skill"] == "network-enumeration")
        check("suggestions carry reuse_first too", "scan_quick" in s["reuse_first"])


# ====================================================================== MCP tools & HTB isolation


def _tools_in_subprocess(env_extra: dict) -> dict:
    code = ("import sys,json,asyncio;sys.path.insert(0,%r);import server;"
            "t=asyncio.run(server.mcp.list_tools());print(json.dumps({x.name:{'d':x.description,'s':x.input_schema}"
            " for x in t}))" % str(REPO))
    env = {k: v for k, v in os.environ.items() if k not in ("PENTEST_MCP_TOOL_GROUPS", "PENTEST_MCP_ENABLE_HTB",
                                                             "HTB_TOKEN")}
    env.update(env_extra)
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120,
                         cwd=tempfile.gettempdir())
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_mcp_registration():
    print("\n[MCP tool registration & metadata]")
    base = json.loads((REPO / "references" / "context-baseline.json").read_text())
    default = _tools_in_subprocess({})
    v2_tools = {"wordlist_catalog", "methodology_route", "adapter_run", "burp_bridge", "platform"}
    check("default registration: 91 tools (v1.0.1's 86 + 5 EngramSec V2 tools)", len(default) == 91
          and v2_tools <= set(default), f"{len(default)}; missing V2: {sorted(v2_tools - set(default))}")
    check("local shell tools are opt-in (not registered by default)",
          not [n for n in default if n.startswith("shell_")])
    for n in ("secret_register", "ssh_authenticated_enum"):
        check(f"v1.0.1 tool {n} registered", n in default)
    check("no HTB / writeup tools by default", not [n for n in default if n.startswith(("htb_", "writeup_"))])
    for n in ("skill_suggest", "skill_context", "context_report"):
        check(f"new tool {n} registered", n in default)
    core = {"session_start", "engagement_resume", "artifact_search", "artifact_read", "smb_enum", "web_dir_scan",
            "methodology_next", "methodology_show", "finding_add", "finding_verify", "scope_check", "metrics_summary",
            "hypothesis_add", "jwt_analyze", "http_repeat", "trace_replay", "artifact_related"}
    check("all core tools still registered", core <= set(default), str(core - set(default)))
    def walk(o, in_props=False):
        if isinstance(o, dict):
            for k, v in o.items():
                if not in_props and k == "title" and isinstance(v, str):
                    yield "title-keyword"
                if not in_props and k == "anyOf" and isinstance(v, list) and len(v) == 2 and {"type": "null"} in v:
                    yield "anyOf-null"
                yield from walk(v, in_props=(k == "properties") and not in_props)
        elif isinstance(o, list):
            for x in o:
                yield from walk(x)
    leftovers = [x for v in default.values() for x in walk(v["s"])]
    check("schemas compact: no title keywords, no anyOf [X, null]", not leftovers, str(leftovers[:5]))
    missing = {n: sorted(set(v["s"].get("required", [])) - set(v["s"].get("properties", {})))
               for n, v in default.items() if set(v["s"].get("required", [])) - set(v["s"].get("properties", {}))}
    check("every required parameter still in its schema (e.g. finding_add.title)", not missing, str(missing))
    check("parameter named 'title' kept", "title" in default["finding_add"]["s"]["properties"]
          and "title" in default["hypothesis_add"]["s"]["properties"])
    check("descriptions <= 250 chars", max(len(v["d"]) for v in default.values()) <= 250,
          str(max((len(v["d"]), k) for k, v in default.items())))
    total = sum(len(v["d"].encode()) + len(json.dumps(v["s"], separators=(",", ":")).encode()) for v in default.values())
    check("tool metadata reduced >= 40% vs baseline", total <= 0.6 * base["mcp_tool_metadata"]["total_bytes"],
          f"{total} vs {base['mcp_tool_metadata']['total_bytes']}")
    for kw, tool in (("never", "methodology_next"), ("approve_state_change", "http_repeat"),
                     ("fails closed", "session_start"), ("no forgery", "jwt_analyze"),
                     ("never write", "smb_enum"), ("Never guesses", "snmp_enum")):
        check(f"security restriction kept in {tool}", kw.lower() in " ".join(default[tool]["d"].split()).lower(),
              default[tool]["d"])
    allg = _tools_in_subprocess({"PENTEST_MCP_TOOL_GROUPS": "htb,writeup"})
    check("explicit groups enable HTB + writeup (101 tools)", len(allg) == 101
          and {"htb_profile", "htb_submit_flag", "writeup_load_text"} <= set(allg), str(len(allg)))
    shg = _tools_in_subprocess({"PENTEST_MCP_TOOL_GROUPS": "shell"})
    check("PENTEST_MCP_TOOL_GROUPS=shell enables the 5 local shell tools (96)", len(shg) == 96
          and {"shell_open", "shell_send", "shell_read", "shell_list", "shell_close"} <= set(shg), str(len(shg)))
    htb = _tools_in_subprocess({"PENTEST_MCP_ENABLE_HTB": "1"})
    check("PENTEST_MCP_ENABLE_HTB=1 enables only HTB", "htb_profile" in htb and "writeup_load_text" not in htb)


def test_htb_isolation_and_validation():
    print("\n[HTB isolation & unchanged validation]")
    import htb_api
    import server
    calls = []
    orig = htb_api.HTBClient.__init__

    def spy(self, *a, **kw):
        calls.append(1)
        return orig(self, *a, **kw)
    htb_api.HTBClient.__init__ = spy
    try:
        with engagement():
            os.environ.pop("HTB_TOKEN", None)
            asyncio.run(server.mcp.call_tool("session_start", {"engagement": "local-ctf", "target": "10.0.0.9"}))
            asyncio.run(server.mcp.call_tool("engagement_summary", {}))
            asyncio.run(server.mcp.call_tool("skill_suggest", {}))
            check("no HTB client created during normal initialization", not calls)
            r = asyncio.run(server.htb_profile())
            check("HTB functions preserved; clean auth error without token",
                  isinstance(r, dict) and r.get("status") == "auth_error", str(r)[:120])
            cs = json.loads(asyncio.run(server.mcp.call_tool("config_status", {})).content[0].text)
            check("config_status reports optional groups", "htb" in cs["tool_groups"]["optional"]
                  and cs["tool_groups"]["enabled"] == [])
            ok = asyncio.run(server.mcp.call_tool("finding_add", {"title": "x one", "target": "t", "tool": None}))
            check("compacted schema: explicit null still accepted", not ok.is_error)
            try:
                bad = asyncio.run(server.mcp.call_tool("finding_add", {"title": "x", "target": "t", "severity": 5}))
                rejected = bad.is_error
            except Exception:  # noqa: BLE001 - ToolError raised in-process
                rejected = True
            check("compacted schema: wrong type still rejected server-side", rejected)
            ev = evidence.store_evidence("command", "m", "t", {"command": ["x"], "stdout": "y"})
            r = json.loads(asyncio.run(server.mcp.call_tool("finding_add", {"title": "linked", "target": "t",
                                                                            "evidence_ids": [ev["evidence_id"]]})).content[0].text)
            check("finding_add links existing evidence", r.get("evidence_ids") == [ev["evidence_id"]])
            r = json.loads(asyncio.run(server.mcp.call_tool("finding_add", {"title": "z", "target": "t",
                                                                            "evidence_ids": ["ev-../../etc/x"]})).content[0].text)
            check("traversal evidence id rejected", r.get("status") == "error")
            check("traversal finding id rejected", evidence.get_finding("../../state/hypotheses") is None
                  and evidence.load_evidence("ev-/../../x") is None and evidence.get_capsule("../x") is None)
    finally:
        htb_api.HTBClient.__init__ = orig


# ====================================================================== metrics & context report


def test_metrics_and_report():
    print("\n[skill metrics & context report]")
    with engagement():
        nmap("445/tcp open microsoft-ds Samba\n")
        skills.skill_suggest()
        skills.skill_context("network-enumeration")
        skills.skill_context("active-directory")        # no LDAP/Kerberos -> unnecessary
        skills.skill_context("bugbounty-recon")         # wrong mode
        a = metrics.metrics_summary()["skills"]
        check("skill loads counted", a["loads"] == 3 and a["distinct"] == 3 and a["suggests"] >= 1)
        check("unnecessary + wrong-mode loads detected", a["unnecessary"] == 1 and a["wrong_mode"] == 1, json.dumps(a))
        import server
        rep = json.loads(asyncio.run(server.mcp.call_tool("context_report", {})).content[0].text)
        l1 = rep["level1_resident"]
        check("L1 resident size measured (CLAUDE.md + skill metadata)", l1["claude_md_bytes"] > 0
              and l1["native_skill_metadata_bytes"] > 0 and l1["native_skills"] == 10)
        check("L2/L3 sizes measured", rep["level2_on_demand"]["max_body_bytes"] <= skills.BODY_BUDGET
              and rep["level3_on_demand"]["methodology_skill_bytes"] > 50000)
        mt = rep["mcp_tool_metadata"]
        check("before/after MCP metadata comparison", mt["baseline_before_step5"]["total_bytes"] == 59547
              and mt["reduction_pct"] >= 40, json.dumps({k: mt.get(k) for k in ("reduction_pct", "reduction_bytes")}))
        check("estimates labelled", "estimate" in rep["estimated_tokens_note"]
              and "estimated_tokens_saved_if_all_loaded" in mt)
        eg = rep["engagement"]
        check("engagement skill/methodology loading reported", eg["skill_contexts"] == 3
              and eg["unnecessary_skill_loads"] == 1 and "estimated_methodology_tokens_avoided" in eg)
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tempfile.mkdtemp()}
    for a in (["skills", "validate"], ["skills", "list"], ["context", "report"]):
        r = subprocess.run([sys.executable, str(REPO / "cli.py")] + a, env=env, capture_output=True, text=True,
                           timeout=120)
        check(f"CLI ctf-recon {' '.join(a)}", r.returncode == 0 and json.loads(r.stdout)["status"] == "ok", r.stderr[-200:])
    r = subprocess.run([sys.executable, str(REPO / "scripts/skills/skills_validate.py")], env=env,
                       capture_output=True, text=True, timeout=120)
    check("standalone script skills_validate", r.returncode == 0 and json.loads(r.stdout)["status"] == "ok")


def test_real_claude_code():
    print("\n[installed Claude Code]")
    exe = shutil.which("claude")
    if not exe:
        SKIP.append("claude not installed")
        print("  [SKIP] claude CLI not installed")
        return
    v = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
    check("Claude Code version detected", "Claude Code" in v, v)
    if os.environ.get("PENTEST_MCP_TEST_CLAUDE") != "1":
        SKIP.append("live skill discovery (set PENTEST_MCP_TEST_CLAUDE=1; uses a model call)")
        print("  [SKIP] live skill discovery — set PENTEST_MCP_TEST_CLAUDE=1 (runs one headless model call)")
        return
    out = subprocess.run([exe, "-p", "Without using any tools: list only the names of available skills among: "
                          + ", ".join(NATIVE) + ". One per line, nothing else.",
                          "--disallowed-tools", "Bash Read Write Edit WebFetch WebSearch"],
                         cwd=str(REPO), capture_output=True, text=True, timeout=300).stdout
    check("Claude Code discovers all 10 project skills", set(NATIVE) <= set(out.split()), out[-300:])


def main():
    print("=" * 70)
    print("Step 5: native skills & context optimization tests")
    print("=" * 70)
    for t in [test_discovery_and_metadata, test_invalid_and_missing, test_selection, test_mode_separation,
              test_progressive_and_methodology, test_reuse_before_rescan, test_mcp_registration,
              test_htb_isolation_and_validation, test_metrics_and_report, test_real_claude_code]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
