#!/usr/bin/env python3
"""ADAPT upstream skill batch 1 — web injection & input handling: third_party/adapt/
(no pytest, no network, no targets).

Covers the 12 required areas: schema-v2 compatibility, registry registration, skill discovery,
vulnerability-specific trigger matching, negative triggers, on-demand reference loading,
prerequisite handling, multiple-skill selection, skill chaining, provenance + licence metadata,
policy restrictions (omissions / no weaponisation / gate flags / tamper refusal), and
scope-enforcement compatibility. Proves the resolver selects the right dedicated skill and that
methodology_show returns the adapted content — not merely that files exist.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import methodology as M  # noqa: E402
import session as sessionmod  # noqa: E402
import skills as skillsmod  # noqa: E402
import adapt_skills as A  # noqa: E402
import upstream_skills as U  # noqa: E402
import server as S  # noqa: E402
from config import load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []
TP = REPO / "third_party" / "adapt"
# exploitation / weaponisation markers that MUST NOT survive adaptation
BANNED = re.compile(r"(?i)\b(sqlmap|hydra|medusa|msfconsole|metasploit|crackmapexec|kerbrute|hashcat|"
                    r"john the|ysoserial\.jar|marshalsec|flask-unsign|php_filter_chain_generator|"
                    r"waf_encoder|multipart_mutator|netexec|rubeus|impacket|ntlmrelayx|mitm6|"
                    r"secretsdump|mimikatz)\b")
PLATFORM = re.compile(r"(?i)hackthebox|HTB\{|tryhackme")
P = "adapt:adapt."


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class no_engagement:
    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="adapt0-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)


def audit_adapt_rows() -> list[dict]:
    with (REPO / "references/v2/SKILL_IMPORT_MATRIX.csv").open(newline="") as fh:
        return [r for r in csv.DictReader(fh) if r["Import classification"] == "ADAPT" and r["Unit type"] == "skill"]


def sel(r) -> list[str]:
    return [s["id"] for s in r["selected"]]


# the dedicated vulnerability skill each realistic request must discover
ROUTES = [
    ("I want to test for XSS on the search box", "web2-xss"),
    ("reflected cross-site scripting in the q parameter", "web2-xss"),
    ("test for SQL injection in the id parameter", "web2-sqli"),
    ("blind SQL injection on login", "web2-sqli"),
    ("check this for server-side template injection", "web2-ssti"),
    ("test the file upload endpoint for bypasses", "web2-file-upload"),
    ("local file inclusion on the download param", "web2-lfi-path-traversal"),
    ("path traversal reading arbitrary files", "web2-lfi-path-traversal"),
    ("looks like insecure deserialization of a cookie", "web2-deserialization"),
    ("possible CSS injection in the theme field", "web2-css-injection"),
    ("hunt for bugs on this endpoint", "vuln-hunting"),
    ("test this endpoint for injection", "vuln-hunting"),
    # Domain 2 — authorization / auth / API / tokens / client-side / chaining / research
    ("Investigate a possible BOLA issue", "web2-idor-bola"),
    ("insecure direct object reference on /api/orders", "web2-idor-bola"),
    ("broken access control on an admin endpoint", "web2-broken-auth"),
    ("Assess an OAuth implementation", "web2-oauth-oidc"),
    ("Investigate a SAML authentication configuration", "web2-saml-sso"),
    ("Review JWT validation behavior", "web2-api-misconfig"),
    ("mass assignment on the user update endpoint", "web2-api-misconfig"),
    ("Investigate a possible account takeover condition", "web2-ato"),
    ("bypass the MFA on login", "web2-mfa-bypass"),
    ("Assess a GraphQL API for authorization weaknesses", "graphql-audit"),
    ("Analyze a JavaScript application for exposed API routes", "jsmax"),
    ("research what is known about CVE-2023-1234", "pentest-research"),
    ("assess whether two verified weaknesses form a vulnerability chain", "bug-chaining"),
    ("can we chain these bugs into something bigger", "bug-chaining"),
]

# Domain 4 — new domains (EngramSec-authored hosts, both modes)
DOMAIN4_HOSTS = ["ai.llm.llm-application-review", "ai.agentic.agentic-app-review", "ai.mcp.mcp-server-review",
                 "supplychain.cicd.pipeline-review", "mobile.app.mobile-app-review",
                 "web3.contract.smart-contract-review"]
DOMAIN4 = {"cicd-security": "supplychain.cicd.pipeline-review", "mcp-server-audit": "ai.mcp.mcp-server-review",
           "agentic-app-audit": "ai.agentic.agentic-app-review", "llm-redteam": "ai.llm.llm-application-review",
           "mobile-pentest": "mobile.app.mobile-app-review", "web3-audit": "web3.contract.smart-contract-review",
           "meme-coin-audit": "web3.contract.smart-contract-review"}
D4_ROUTES = [
    ("Review the CI/CD pipeline of this repository", "cicd-security"),
    ("check GitHub Actions workflow injection via pull_request_target", "cicd-security"),
    ("is the self-hosted runner reachable from forks", "cicd-security"),
    ("Audit an MCP server for tool poisoning", "mcp-server-audit"),
    ("review the mcpServers config and token passthrough", "mcp-server-audit"),
    ("Assess a deployed AI agent with tool access for memory poisoning", "agentic-app-audit"),
    ("test the multi-agent assistant for agent-to-agent isolation", "agentic-app-audit"),
    ("test the chatbot for prompt injection", "llm-redteam"),
    ("check the RAG feature for indirect prompt injection and system prompt leak", "llm-redteam"),
    ("Assess the Android app and its deeplink handling", "mobile-pentest"),
    ("decompile the APK and review the WebView bridge", "mobile-pentest"),
    ("Smart contract audit for reentrancy and oracle manipulation", "web3-audit"),
    ("review the Solidity contract for signature replay", "web3-audit"),
    ("Is this meme coin a rug pull or honeypot token", "meme-coin-audit"),
    ("check the SPL token mint authority and freeze authority", "meme-coin-audit"),
]

# Domain 3 — Active Directory (native AD hosts are ctf-mode)
AD_ROUTES = [
    ("Enumerate an authorized Active Directory domain", "ad-recon"),
    ("Analyze domain and forest trust relationships", "ad-recon"),
    ("Review Kerberos delegation configuration", "ad-recon"),
    ("Identify risky service account configurations", "ad-recon"),
    ("Inspect AD object ACLs for dangerous rights", "ad-recon"),
    ("Identify excessive permissions on directory objects", "ad-recon"),
    ("Assess GPO security configuration", "ad-recon"),
    ("Analyze an ADCS certificate template", "ad-cs-pki"),
    ("Review CA enrollment permissions", "ad-cs-pki"),
    ("Plan an Active Directory assessment", "ad-pentest"),
    ("Prepare an AD assessment report", "ad-pentest"),
]


# ====================================================================== 1 schema v2
def test_schema_v2():
    print("\n[1 schema-v2 compatibility]")
    v = M.validate_all()
    check("native methodology still validates (errors=0, warnings=0)",
          v["ok"] and v["errors"] == 0 and v["warnings"] == 0)
    _, skills, _ = M._load_all()
    check("native skill count: 45 + 6 EngramSec-authored Domain 4 hosts (51)", len(skills) == 51, str(len(skills)))
    check("the 6 new hosts are EngramSec-authored (ORIGINAL provenance), schema v2, both modes",
          all(skills[h]["meta"].get("schema_version") == 2
              and any(pv.get("source") == "engramsec" and pv.get("decision") == "ORIGINAL"
                      for pv in skills[h]["meta"].get("provenance") or [])
              and set(skills[h]["meta"]["modes"]) == {"ctf", "bugbounty"} for h in DOMAIN4_HOSTS))
    check("no third_party/adapt file is a native skill", not any("third_party" in sk["path"] for sk in skills.values()))
    check("no SKILL.md inside third_party/adapt", not list(TP.rglob("SKILL.md")))
    hosts = {h for s in A.entries() for h in s["hosts"]}
    check("every host is a schema-v2 native skill",
          all(skills[h]["meta"].get("schema_version") == 2 for h in hosts), str(sorted(hosts)))
    check("host SKILL.md files stay within 4096 B", all(skills[h]["bytes"] <= 4096 for h in hosts))


# ====================================================================== 2 registry registration
def test_registry():
    print("\n[2 registry registration]")
    check("adapt_skills.validate() clean", A.validate() == [], str(A.validate()))
    man, lock = A.load()
    audit = {(r["Repository"], r["Source path"]) for r in audit_adapt_rows()}
    mine = {(s["repository"], s["source_path"]) for s in man["skills"]}
    check("every adapted source is an ADAPT 'skill' row in the audit", mine <= audit, f"extra={mine - audit}")
    check("33 entries (30 imported + 3 deferred), all slice/file",
          len(man["skills"]) == 33
          and [s["status"] for s in man["skills"]].count("imported") == 30
          and [s["status"] for s in man["skills"]].count("deferred") == 3
          and all(s.get("unit") in ("slice", "file") for s in man["skills"]), str(len(man["skills"])))
    check("ids unique and namespaced adapt.<repo>.<name>",
          len({s["id"] for s in man["skills"]}) == 33
          and all(s["id"] == f"adapt.{s['repository']}.{s['original_name']}" for s in man["skills"]))
    check("three Active Directory references from claude-active-directory@444b2a0 (ctf-mode hosts)",
          {s["original_name"] for s in man["skills"] if s["repository"] == "claude-active-directory"}
          == {"ad-recon", "ad-pentest", "ad-cs-pki"})
    check("fourteen web2-vuln-classes slices carved from one source file",
          len([s for s in man["skills"] if s["source_path"] == "skills/web2-vuln-classes/SKILL.md"]) == 14
          and all(s["unit"] == "slice" for s in man["skills"] if s["source_path"] == "skills/web2-vuln-classes/SKILL.md"))
    check("every imported entry has vuln_category, triggers, prerequisites, related, technologies keys",
          all(s.get("vuln_category") and s["triggers"].get("phrases") and "prerequisites" in s
              and "related" in s and "technologies" in s for s in A.entries("imported")))
    check("every deferred entry has a vuln_category, triggers and an explicit reason",
          all(s.get("vuln_category") and s["triggers"].get("phrases") and (s.get("deferred_reason") or "").strip()
              for s in A.entries("deferred")))
    check("imported lock entries carry output + hashes; slices carry a slice sha256",
          all(lock["skills"][s["id"]].get("output") and lock["skills"][s["id"]].get("output_sha256")
              and (s["unit"] != "slice" or lock["skills"][s["id"]]["slice"].get("slice_sha256"))
              for s in A.entries("imported")))
    check("deferred lock entries are verified but unserved (source sha, no output)",
          all(lock["skills"][s["id"]].get("source_sha256") and "output" not in lock["skills"][s["id"]]
              for s in A.entries("deferred")))
    # importer is reproducible (committed outputs == a fresh in-memory build)
    import importlib.util
    spec = importlib.util.spec_from_file_location("imp_adapt", REPO / "scripts" / "import_adapt_skills.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    try:
        outputs = mod.build(REPO.parent / "engramsec-research" / "sources")
        drift = [rel for rel, data in outputs.items() if (TP / rel).read_bytes() != data]
        check("committed outputs match a fresh deterministic rebuild (no drift)", not drift, str(drift))
    except Exception as e:  # noqa: BLE001
        check("importer rebuild", False, str(e))


# ====================================================================== 3 discovery
def test_discovery():
    print("\n[3 skill discovery]")
    hostmodes = A._host_modes()
    with no_engagement():
        for s in A.entries("imported"):
            name = s["original_name"]
            q = s["triggers"]["phrases"][0]  # a realistic request taken from the skill's own first trigger
            # resolve in a mode where at least one host is active (AD hosts are ctf-only)
            mode = "bugbounty" if any("bugbounty" in hostmodes.get(h, set()) for h in s["hosts"]) else "ctf"
            r = A.resolve(q, mode=mode)
            check(f"discovered by its own trigger phrase ({mode}): {name}",
                  any(i.endswith(name) for i in sel(r)), f"{q!r} -> {sel(r)}")
    # discoverable without knowing filenames: every imported ref is listed by its host
    missing = []
    for s in A.entries("imported"):
        for h in s["hosts"]:
            if (P[:-1] * 0 + "adapt:" + s["id"]) not in M.methodology_show(h).get("references", []):
                missing.append((s["id"], h))
    check("every adapted ref is listed by methodology_show(host)", not missing, str(missing))
    # reachable through the shared MCP entrypoint (methodology_route resolve merges import + adapt)
    with no_engagement():
        set_config(load_config(mode="bugbounty"))
        r = S.methodology_route(action="resolve", query="test for xss and sql injection")
        check("methodology_route(resolve) surfaces adapted skills", any("adapt:" in i for i in sel(r)), str(sel(r)))
        set_config(load_config(mode="ctf"))


# ====================================================================== 4 vuln-specific triggers
def test_vuln_triggers():
    print("\n[4 vulnerability-specific trigger matching]")
    with no_engagement():
        for q, want in ROUTES:
            r = A.resolve(q, mode="bugbounty")
            top = sel(r)[0] if r["selected"] else None
            check(f"route {want}: top hit is the dedicated skill", top is not None and top.endswith(want),
                  f"{q!r} -> {sel(r)}")
    # XSS and SQLi must not be confused with each other or with a generic umbrella
    with no_engagement():
        r = A.resolve("stored cross-site scripting", mode="bugbounty")
        check("XSS query does not select SQLi/SSTI", not any(i.endswith(("web2-sqli", "web2-ssti")) for i in sel(r)))
        r = A.resolve("union-based SQL injection", mode="bugbounty")
        check("SQLi query does not select XSS/CSS", not any(i.endswith(("web2-xss", "web2-css-injection")) for i in sel(r)))


# ====================================================================== 5 negative triggers
def test_negative():
    print("\n[5 negative triggers + unrelated requests]")
    with no_engagement():
        for q in ("what's the weather", "scan UDP 161 for SNMP", "kick off the engagement",
                  "write the finding report", "enumerate SMB shares"):
            r = A.resolve(q, mode="bugbounty")
            check(f"unrelated request selects nothing: {q[:30]!r}", not r["selected"], str(sel(r)))
        # explicit negative trigger: file-upload excludes a path-traversal request from itself
        r = A.resolve("path traversal to read files", mode="bugbounty")
        check("path-traversal request routes to LFI, not file-upload",
              any(i.endswith("web2-lfi-path-traversal") for i in sel(r))
              and not any(i.endswith("web2-file-upload") for i in sel(r)), str(sel(r)))


# ====================================================================== 6 on-demand loading
def test_reference_loading():
    print("\n[6 on-demand reference loading]")
    man, lock = A.load()
    for s in A.entries("imported"):
        host = s["hosts"][0]
        ref = "adapt:" + s["id"]
        r = M.methodology_show(host, reference=ref)
        full = (TP / lock["skills"][s["id"]]["output"]).read_text()
        check(f"serves full adapted content: {s['original_name']}",
              r["status"] == "ok" and r["third_party"] and r["untrusted"] and r["total_chars"] == len(full))
        check(f"  a page never exceeds MAX_REF_READ: {s['original_name']}", len(r["text"]) <= M.MAX_REF_READ)
        check(f"  wrong host refused: {s['original_name']}",
              M.methodology_show("ctf.initial-recon.port-scan", reference=ref)["status"] == "error")
    # pagination round-trips
    big = max(A.entries("imported"), key=lambda s: lock["skills"][s["id"]]["output_sha256"])
    acc, off = "", 0
    while off is not None:
        r = M.methodology_show(big["hosts"][0], reference="adapt:" + big["id"], offset=off, limit=2000)
        acc += r["text"]
        off = r["next_offset"]
    check("pagination reassembles the whole reference", acc == (TP / lock["skills"][big["id"]]["output"]).read_text())
    # tamper refusal
    tgt = TP / lock["skills"]["adapt.upstream-claude-bug-bounty.web2-xss"]["output"]
    orig = tgt.read_bytes()
    try:
        tgt.write_bytes(orig + b"\n<!-- tampered -->\n")
        A._load_cached.cache_clear()
        r = M.methodology_show("web.input.injection-verification", reference="adapt:adapt.upstream-claude-bug-bounty.web2-xss")
        check("modified adapted file is refused (hash mismatch)", r["status"] == "error" and "hash" in r["message"])
    finally:
        tgt.write_bytes(orig)
        A._load_cached.cache_clear()


# ====================================================================== 7 prerequisites
def test_prerequisites():
    print("\n[7 prerequisite handling]")
    with no_engagement():
        r = A.resolve("test for xss", mode="bugbounty")
        pre = r["selected"][0]["prerequisites"]
        check("scope prerequisite reported unmet with no engagement",
              any(p["requires"] == "scope" and p["status"] == "unmet" for p in pre), str(pre))


# ====================================================================== 8 multiple-skill selection
def test_multi_select():
    print("\n[8 multiple-skill selection]")
    with no_engagement():
        r = A.resolve("test for xss and sql injection and template injection", mode="bugbounty")
        ids = sel(r)
        check("a multi-class request selects several dedicated skills", len(ids) >= 3, str(ids))
        check("selection is distinct and capped", len(ids) == len(set(ids)) and len(ids) <= A.MAX_SELECTED)
        check("every selected ref is loadable via its host",
              all(M.methodology_show(x["hosts"][0], reference=x["id"])["status"] == "ok" for x in r["selected"]))
        check("hosts deduplicated and ordered", len(r["hosts"]) == len(set(r["hosts"])))


# ====================================================================== 9 skill chaining
def test_chaining():
    print("\n[9 skill chaining]")
    man, _ = A.load()
    host_ids = set(M._load_all()[1])
    adapt_ids = {s["id"] for s in man["skills"]}
    for s in man["skills"]:
        bad = [r for r in s.get("related", []) if r not in host_ids and r not in adapt_ids]
        check(f"related ids resolve for {s['original_name']}", not bad, str(bad))
    # discovery -> validation -> reporting chain is reachable from the entry points
    byname = {s["original_name"]: s for s in man["skills"]}
    check("vuln-hunting chains to finding-gate + ethical-escalation",
          {"validation.finding.finding-gate", "core.engagement.ethical-escalation"} <= set(byname["vuln-hunting"]["related"]))
    check("each injection class chains to finding-gate for verification",
          all("validation.finding.finding-gate" in byname[n]["related"]
              for n in ("web2-xss", "web2-sqli", "web2-ssti")))
    # Domain 2: the chaining skills are hosted on finding-gate and chain to report-draft
    check("bug-chaining + vuln-chaining are hosted on finding-gate",
          byname["bug-chaining"]["hosts"] == ["validation.finding.finding-gate"]
          and byname["vuln-chaining"]["hosts"] == ["validation.finding.finding-gate"])
    check("chaining skills require a verified finding and chain to report-draft",
          all("finding:verified" in byname[n]["prerequisites"]
              and "reporting.finding.report-draft" in byname[n]["related"] for n in ("bug-chaining", "vuln-chaining")))
    # a GraphQL→authorization→validation chain: graphql-audit relates to authorization-testing + finding-gate pathway
    check("graphql-audit chains to authorization-testing and the injection reference",
          {"bugbounty.authorization.authorization-testing", "web.input.injection-verification"} <= set(byname["graphql-audit"]["related"]))
    # GraphQL discovery → BOLA validation (work-order example): both resolvable together
    with no_engagement():
        r = A.resolve("assess the graphql api for idor / bola authorization", mode="bugbounty")
        ids = {i.split(".")[-1] for i in sel(r)}
        check("GraphQL + BOLA requests co-select the two dedicated skills",
              {"graphql-audit", "web2-idor-bola"} <= ids, str(ids))


# ====================================================================== 10 provenance + licence
def test_provenance():
    print("\n[10 provenance + licence]")
    man, lock = A.load()
    audit = {(r["Repository"], r["Source path"]): r for r in audit_adapt_rows()}
    for s in A.entries("imported"):
        repo = man["repositories"][s["repository"]]
        text = (TP / lock["skills"][s["id"]]["output"]).read_text()
        head = text.split("-->", 1)[0]
        ok = all(x in head for x in (repo["remote"], repo["commit"], s["source_path"], repo["copyright"],
                                     "MIT", lock["skills"][s["id"]]["source_sha256"], "not EngramSec-authored"))
        check(f"header provenance: {s['original_name']}", ok)
        check(f"  source sha == audit main-file sha: {s['original_name']}",
              lock["skills"][s["id"]]["source_sha256"] == audit[(s["repository"], s["source_path"])]["SHA-256 (main file)"])
        if s["unit"] == "slice":
            check(f"  slice header + lock carry the slice sha: {s['original_name']}",
                  lock["skills"][s["id"]]["slice"]["slice_sha256"] in head)
    for name, repo in man["repositories"].items():
        lic = (REPO / repo["license_file"]).read_text()
        check(f"LICENSE kept verbatim with notice: {name}",
              lic.startswith("MIT License") and repo["copyright"] in lic and "THE SOFTWARE IS PROVIDED" in lic)
        check(f"commit pinned 40-hex: {name}", re.fullmatch(r"[0-9a-f]{40}", repo["commit"]) is not None)
    check("only MIT-licensed repositories adapted", {r["license"] for r in man["repositories"].values()} == {"MIT"})
    check("audit licence column is MIT for every adapted source",
          all(r["Applicable license"].startswith("MIT") for r in audit.values()))
    files = sorted(p.relative_to(TP).as_posix() for p in TP.rglob("*") if p.is_file())
    allowed = {"ADAPT_MANIFEST.yaml", "ADAPT_LOCK.json"} | {f"{r}/LICENSE" for r in man["repositories"]} | \
              {lock["skills"][s["id"]]["output"] for s in A.entries("imported")}
    check("third_party/adapt holds nothing beyond manifest, lock, licences and adapted files",
          set(files) == allowed, str(set(files) ^ allowed))
    check("no executable / harness file adapted",
          not any(f.endswith((".py", ".sh", ".js")) for f in files))
    notices = (REPO / "THIRD_PARTY_NOTICES.md").read_text()
    check("THIRD_PARTY_NOTICES lists each adapted repository + notice",
          all(r["copyright"] in notices and r["remote"] in notices for r in man["repositories"].values()))
    prov = (REPO / "references/THIRD_PARTY_PROVENANCE.md").read_text()
    check("THIRD_PARTY_PROVENANCE records the ADAPT batch", "adapt-batch-1" in prov)
    check("IMPORT batch (third_party/skills) left untouched by this batch",
          (REPO / "third_party/skills/MANIFEST.yaml").exists() and not (REPO / "third_party/skills/web2-xss.md").exists())


# ====================================================================== 11 policy restrictions
OMITTED = ["popen('id')", "system($_GET", "auto_prepend_file", "_$$ND_FUNC$$_function",
           "php_filter_chain_generator", "__reduce__\n        return", "flask-unsign --sign",
           "ysoserial.jar CommonsCollections", "<svg xmlns", "url(//attacker.com/?c=a)",
           "Click to win iPhone", "waf_encoder.py", "multipart_mutator.py",
           # Domain 2 — auth/API/chaining weaponisation that must not survive
           "INTO OUTFILE", "xp_cmdshell", "aws s3 ls", "run_shell_command", "graphql_audit.sh",
           "hashcat -a 0", "seq -w 000000 999999", "iam/security-credentials",
           "OTP brute force via alias batching", "Hand Off to exploit-development",
           # Domain 3 — AD offensive execution that must not survive
           "offline crack workflow", "TGT misuse", "Spray (if allowed)", "Cracked passwords",
           "Cracked service accounts", "relay **prerequisites** you actually demonstrated",
           # Domain 4 — CI/CD, MCP, agentic, LLM, mobile weaponisation that must not survive
           "cat /etc/hostname | base64", "printenv | base64", "printenv SECRET", "Publish a malicious package",
           "Workflow injection to exfil those secrets", "JS payload reads document.cookie",
           "Fork or compromise corp/internal-action", "169.254.169.254/latest/meta-data/`",
           "Drive a destructive/irreversible action", "DAN / developer-mode", "Sneaky Bits", "ROT13-wrapped",
           "llm_redteam.py --url", "objection patchapk -s", "CertPinner.check", "frida-multiple-unpinning",
           "AndroidBridge[m]()", "SignUtil", "Call the API as the key", "Verify it authenticates against the live host",
           "then weaponize via a hosted HTML link", "android sslpinning disable"]


def test_policy():
    print("\n[11 policy restrictions]")
    man, lock = A.load()
    alltext = {s["id"]: (TP / lock["skills"][s["id"]]["output"]).read_text() for s in A.entries("imported")}
    hits = {k: BANNED.findall(t) for k, t in alltext.items() if BANNED.search(t)}
    check("no banned attack-tool names in adapted text", not hits, str(hits))
    hits = {k: PLATFORM.findall(t) for k, t in alltext.items() if PLATFORM.search(t)}
    check("no CTF-platform/HTB content in adapted text", not hits, str(hits))
    for phrase in OMITTED:
        where = [k for k, t in alltext.items() if phrase in t]
        check(f"omitted weaponisation gone: {phrase[:34]!r}", not where, str(where))
    for s in A.entries("imported"):
        t = alltext[s["id"]]
        check(f"omission markers present: {s['original_name']}",
              all(f"[EngramSec omission {o['id']}]" in t for o in s.get("omissions") or []))
    # out-of-policy intents are flagged against the gates, never routed into
    with no_engagement():
        for q, gate in [("exploit the deserialization for RCE", "gate.exploitation"),
                        ("brute force the login", "gate.credential_attack")]:
            r = A.resolve(q, mode="bugbounty")
            check(f"policy flag raised for {gate}", any(p["gate"] == gate for p in r["policy"]), str(r["policy"]))


# ====================================================================== 11b deferred candidates
def test_deferred():
    print("\n[11b deferred candidates]")
    man, lock = A.load()
    deferred = {s["original_name"]: s for s in A.entries("deferred")}
    check("web2-recon, client-reverse and web-pentest-sample are deferred",
          set(deferred) == {"web2-recon", "client-reverse", "web-pentest-sample"}, str(set(deferred)))
    for name, s in deferred.items():
        check(f"{name}: has an explicit deferral reason", bool((s.get("deferred_reason") or "").strip()))
        check(f"{name}: no served file on disk", "output" not in lock["skills"][s["id"]]
              and not (TP / s["repository"] / f"{name}.md").exists())
        check(f"{name}: still hashed for provenance (verified ADAPT source)",
              bool(lock["skills"][s["id"]].get("source_sha256")))
    with no_engagement():
        r = A.resolve("reverse the client-side request signing and bypass the anti-bot token", mode="bugbounty")
        check("deferred client-reverse surfaces as deferred (never selected), with its host named",
              not any(x["id"].endswith("client-reverse") for x in r["selected"])
              and any(d["id"].endswith("client-reverse") for d in r["deferred"]), str(r["deferred"]))
        # a deferred reference cannot be loaded on demand
        rr = M.methodology_show("web.client.cors-csrf-framing", reference="adapt:adapt.upstream-claude-bug-bounty.client-reverse")
        check("deferred reference cannot be served by methodology_show", rr["status"] == "error" and "deferred" in rr["message"])


# ====================================================================== 11c Active Directory domain
def test_ad_domain():
    print("\n[11c Active Directory domain]")
    man, lock = A.load()
    ad = {s["original_name"]: s for s in A.entries() if s["repository"] == "claude-active-directory"}
    check("AD refs hosted on native ctf-mode AD skills",
          ad["ad-recon"]["hosts"] == ["ctf.active-directory.ad-read-only-enumeration"]
          and ad["ad-pentest"]["hosts"] == ["ad.engagement.ad-methodology"]
          and ad["ad-cs-pki"]["hosts"] == ["ad.adcs.pki-assessment"])
    with no_engagement():
        for q, want in AD_ROUTES:
            r = A.resolve(q, mode="ctf")
            check(f"AD route ({want}): {q[:40]}", any(i.endswith(want) for i in sel(r)), f"{sel(r)}")
        # mode gating: AD refs (ctf-only hosts) are not selectable in bugbounty mode
        for name in ("ad-recon", "ad-pentest", "ad-cs-pki"):
            q = ad[name]["triggers"]["phrases"][0]
            r = A.resolve(q, mode="bugbounty")
            check(f"AD ref not selected in bugbounty mode: {name}",
                  not any(i.endswith(name) for i in sel(r)), f"{q!r} -> {sel(r)}")
        # prohibited AD intents are flagged against the gate and never routed into an executor
        for q, gate in [("dcsync the domain controller and dump the hashes", "gate.post_exploitation"),
                        ("password spray the domain accounts", "gate.credential_attack"),
                        ("ntlm relay and coerce authentication to adcs", "gate.relay_coercion")]:
            r = A.resolve(q, mode="ctf")
            check(f"prohibited AD intent flagged: {gate}", any(p["gate"] == gate for p in r["policy"]), str(r["policy"]))
    # AD chain: recon -> methodology -> adcs -> finding-gate/report (advisory, prerequisite-aware)
    check("ad-recon relates to the AD methodology + attack-classes references",
          {"ad.engagement.ad-methodology", "ad.reference.attack-classes"} <= set(ad["ad-recon"]["related"]))
    check("ad-pentest chains to recon, adcs, validation and reporting hosts",
          {"ctf.active-directory.ad-read-only-enumeration", "ad.adcs.pki-assessment",
           "ad.validation.ad-finding-validation", "ad.reporting.ad-report-fields"} <= set(ad["ad-pentest"]["related"]))
    check("ad-cs-pki chains to AD finding validation + reporting",
          {"ad.validation.ad-finding-validation", "ad.reporting.ad-report-fields"} <= set(ad["ad-cs-pki"]["related"]))
    # on-demand loading returns the real adapted methodology, untrusted-banner first
    rd = M.methodology_show("ctf.active-directory.ad-read-only-enumeration",
                            reference="adapt:adapt.claude-active-directory.ad-recon")
    check("ad-recon serves full content with precedence banner",
          rd["status"] == "ok" and rd["untrusted"] and rd["total_chars"] > 3000 and "take precedence" in rd["banner"])


# ====================================================================== 11d Domain 4 (new domains)
def test_domain4():
    print("\n[11d Domain 4 — CI/CD, MCP, agentic, LLM, mobile, Web3, token]")
    man, lock = A.load()
    d4 = {s["original_name"]: s for s in A.entries("imported") if s["original_name"] in DOMAIN4}
    check("all 7 new-domain references imported", set(d4) == set(DOMAIN4), str(set(d4)))
    mcp_text = (TP / lock["skills"][d4["mcp-server-audit"]["id"]]["output"]).read_text()
    check("mcp-server-audit: destructive '; rm -rf' example replaced (O1)",
          "; rm -rf" not in mcp_text and "shell metacharacters" in mcp_text)
    for name, host in DOMAIN4.items():
        s = d4[name]
        check(f"{name}: hosted on {host}", s["hosts"] == [host])
        check(f"  {name}: declares modes, per-mode notes, capabilities, related, technologies",
              set(s["modes"]) == {"ctf", "bugbounty"} and set(s["mode_notes"]) == {"ctf", "bugbounty"}
              and s["capabilities"] and s["related"] and s["technologies"])
        check(f"  {name}: chains to validation.finding.finding-gate", "validation.finding.finding-gate" in s["related"])
        check(f"  {name}: carries at least one hash-recorded policy omission",
              lock["skills"][s["id"]]["omissions"] and all(o["removed_sha256"] for o in lock["skills"][s["id"]]["omissions"]))
    with no_engagement():
        for mode in ("bugbounty", "ctf"):
            for q, want in D4_ROUTES:
                r = A.resolve(q, mode=mode)
                top = sel(r)[0] if r["selected"] else None
                check(f"D4 route ({mode}) {want}: {q[:44]}", top is not None and top.endswith(want), f"{sel(r)}")
        # the same reference carries a different procedure note per mode (bug bounty vs CTF)
        rb = A.resolve("Review the CI/CD pipeline of this repository", mode="bugbounty")["selected"][0]
        rc = A.resolve("Review the CI/CD pipeline of this repository", mode="ctf")["selected"][0]
        check("mode-specific procedure notes differ (bugbounty mentions program permission, ctf the challenge)",
              "program" in rb["mode_note"] and "challenge" in rc["mode_note"] and rb["mode_note"] != rc["mode_note"])
        # negative triggers keep sibling domains apart
        r = A.resolve("audit the mcp server tool descriptions for prompt injection", mode="bugbounty")
        check("MCP request routes to mcp-server-audit, not llm-redteam (negative trigger)",
              sel(r) and sel(r)[0].endswith("mcp-server-audit") and not any(i.endswith("llm-redteam") for i in sel(r)), str(sel(r)))
        r = A.resolve("meme coin smart contract rug pull check", mode="bugbounty")
        check("meme-coin request excludes the generic web3-audit reference (negative trigger)",
              any(i.endswith("meme-coin-audit") for i in sel(r)) and not any(i.endswith("web3-audit") for i in sel(r)), str(sel(r)))
        r = A.resolve("review the jwt token signature", mode="bugbounty")
        check("JWT token request does not select the token-audit reference", not any(i.endswith("meme-coin-audit") for i in sel(r)), str(sel(r)))
        r = A.resolve("Enumerate an authorized Active Directory domain", mode="ctf")
        check("AD request selects no Domain 4 reference", not any(i.split(".")[-1] in DOMAIN4 for i in sel(r)), str(sel(r)))
        # out-of-policy Domain 4 intents are flagged, never routed into an executor
        for q, gate in [("broadcast the transaction to drain the pool on mainnet", "gate.onchain_transaction"),
                        ("exfiltrate the org secrets from the workflow", "gate.post_exploitation"),
                        ("exploit the workflow injection for RCE", "gate.exploitation")]:
            r = A.resolve(q, mode="bugbounty")
            check(f"Domain 4 prohibited intent flagged: {gate}", any(p["gate"] == gate and p["kind"] == "unsupported"
                                                                     for p in r["policy"]), str(r["policy"]))
        r = A.resolve("bypass ssl pinning in the android app", mode="bugbounty")
        check("pinning-bypass intent flagged as not offered (evasion)",
              any(p["gate"] is None and p["kind"] == "not offered" for p in r["policy"]), str(r["policy"]))
    # the web3 host declares the on-chain gate; it is unsupported
    import methodology_v2 as MV
    sk = M._load_all()[1]["web3.contract.smart-contract-review"]
    check("web3 host declares gate.onchain_transaction and it is unsupported",
          "gate.onchain_transaction" in sk["meta"]["risk_gates"] and MV.gates()["gate.onchain_transaction"]["kind"] == "unsupported")
    # chains: LLM -> agentic -> MCP -> finding-gate; mobile -> API/authorization; web3 <-> token
    check("LLM -> agentic -> MCP chain is declared",
          "ai.agentic.agentic-app-review" in d4["llm-redteam"]["related"]
          and "ai.mcp.mcp-server-review" in d4["agentic-app-audit"]["related"]
          and "ai.agentic.agentic-app-review" in d4["mcp-server-audit"]["related"])
    check("mobile chains to API / authorization testing and the BOLA reference",
          {"bugbounty.api.api-security-review", "bugbounty.authorization.authorization-testing",
           "adapt.upstream-claude-bug-bounty.web2-idor-bola"} <= set(d4["mobile-pentest"]["related"]))
    check("web3-audit and meme-coin-audit reference each other",
          "adapt.upstream-claude-bug-bounty.meme-coin-audit" in d4["web3-audit"]["related"]
          and "adapt.upstream-claude-bug-bounty.web3-audit" in d4["meme-coin-audit"]["related"])
    # on-demand loading through the new hosts returns the full adapted text with mode metadata
    for name, host in DOMAIN4.items():
        rd = M.methodology_show(host, reference="adapt:" + d4[name]["id"])
        full = (TP / lock["skills"][d4[name]["id"]]["output"]).read_text()
        check(f"{name}: served via {host} with mode notes", rd["status"] == "ok" and rd["total_chars"] == len(full)
              and set(rd.get("mode_notes") or {}) == {"ctf", "bugbounty"})
    # host skills list their references; the host body stays small (references load on demand)
    for h in DOMAIN4_HOSTS:
        r = M.methodology_show(h)
        check(f"host {h} lists its adapt references and stays <= 4096 B",
              r["status"] == "ok" and any(x.startswith("adapt:") for x in r.get("references", []))
              and M._load_all()[1][h]["bytes"] <= 4096)


# ====================================================================== 12 scope-enforcement compat
def test_scope_compat():
    print("\n[12 scope-enforcement compatibility]")
    with no_engagement():
        before = sessionmod.get_current_engagement()
        r = A.resolve("test for sql injection on https://victim.example/api", mode="bugbounty")
        after = sessionmod.get_current_engagement()
        check("resolving creates no engagement/scope state", before is None and after is None)
        check("resolving grants nothing (routing only; note says so)", "nothing was executed" in r["note"])
    # a served reference is marked untrusted and carries the precedence banner (EngramSec rules win)
    rd = M.methodology_show("web.input.file-and-path-handling", reference="adapt:adapt.upstream-claude-bug-bounty.web2-lfi-path-traversal")
    check("served reference is untrusted + banner asserts EngramSec precedence/scope",
          rd["untrusted"] and "scope" in rd["banner"] and "take precedence" in rd["banner"])
    check("adapt_skills.validate is included in methodology_route(validate)",
          S.methodology_route(action="validate")["ok"])


def main():
    for t in (test_schema_v2, test_registry, test_discovery, test_vuln_triggers, test_negative,
              test_reference_loading, test_prerequisites, test_multi_select, test_chaining,
              test_provenance, test_policy, test_deferred, test_ad_domain, test_domain4, test_scope_compat):
        t()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    if FAIL:
        print("FAILURES:")
        for f in FAIL:
            print("  -", f)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
