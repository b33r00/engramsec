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
                    r"waf_encoder|multipart_mutator)\b")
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


# ====================================================================== 1 schema v2
def test_schema_v2():
    print("\n[1 schema-v2 compatibility]")
    v = M.validate_all()
    check("native methodology still validates (errors=0, warnings=0)",
          v["ok"] and v["errors"] == 0 and v["warnings"] == 0)
    _, skills, _ = M._load_all()
    check("native skill count unchanged (45)", len(skills) == 45, str(len(skills)))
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
    check("22 entries (20 imported + 2 deferred), all slice/file",
          len(man["skills"]) == 22
          and [s["status"] for s in man["skills"]].count("imported") == 20
          and [s["status"] for s in man["skills"]].count("deferred") == 2
          and all(s.get("unit") in ("slice", "file") for s in man["skills"]), str(len(man["skills"])))
    check("ids unique and namespaced adapt.<repo>.<name>",
          len({s["id"] for s in man["skills"]}) == 22
          and all(s["id"] == f"adapt.{s['repository']}.{s['original_name']}" for s in man["skills"]))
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
    with no_engagement():
        for s in A.entries("imported"):
            name = s["original_name"]
            q = s["triggers"]["phrases"][0]  # a realistic request taken from the skill's own first trigger
            r = A.resolve(q, mode="bugbounty")
            check(f"discovered by its own trigger phrase: {name}",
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
           "OTP brute force via alias batching", "Hand Off to exploit-development"]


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
    check("web2-recon and client-reverse are deferred", set(deferred) == {"web2-recon", "client-reverse"}, str(set(deferred)))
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
              test_provenance, test_policy, test_deferred, test_scope_compat):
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
