#!/usr/bin/env python3
"""V2.1 — AD packs + knowledge patterns, and the v1 -> v2 skill schema migration (no pytest).

Backward compatibility is checked against a GOLDEN routing snapshot
(tests/fixtures/v21_routing_golden.json) captured from the schema-v1 skills BEFORE
the migration (`python tests/test_v21_ad_migration.py --write-golden` on the
pre-migration tree). The migrated skills must produce the same mode-specific
recommendations (ids, order, scores), blocked/prerequisite/out-of-scope sets, L1
list, native-skill methodology offers, and identical skill bodies.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

import methodology as M  # noqa: E402
import methodology_v2 as mv2  # noqa: E402
import service_inventory as si  # noqa: E402
import session as sessionmod  # noqa: E402
from config import load_config, set_config  # noqa: E402

GOLDEN = REPO / "tests" / "fixtures" / "v21_routing_golden.json"
V1_IDS = sorted([
    "bugbounty.api.api-security-review", "bugbounty.authentication.authentication-testing",
    "bugbounty.authorization.authorization-testing", "bugbounty.business-logic.business-logic-review",
    "bugbounty.input-validation.input-handling-review", "bugbounty.reconnaissance.asset-discovery",
    "bugbounty.reconnaissance.scope-review", "bugbounty.reporting.finding-documentation",
    "bugbounty.web.configuration-review", "bugbounty.web.web-surface-mapping",
    "ctf.active-directory.ad-read-only-enumeration", "ctf.initial-recon.findings-tracking",
    "ctf.initial-recon.port-scan", "ctf.linux.linux-host-enumeration", "ctf.network.dns-enumeration",
    "ctf.network.ftp-enumeration", "ctf.network.rdp-enumeration", "ctf.network.smb-enumeration",
    "ctf.network.smtp-enumeration", "ctf.network.snmp-enumeration", "ctf.network.ssh-enumeration",
    "ctf.privilege-enumeration.local-privilege-enumeration", "ctf.web.vhost-discovery",
    "ctf.web.web-surface-mapping", "ctf.windows.windows-host-enumeration"])
AD_NEW = ["ad.reference.attack-classes", "ad.validation.ad-finding-validation", "ad.reporting.ad-report-fields"]

PASS, FAIL, SKIP = [], [], []

LAB_SCAN = ("Nmap scan report for 10.0.0.5\n445/tcp open  microsoft-ds Samba smbd 4\n80/tcp open  http Apache httpd "
            "2.4.41\n389/tcp open  ldap\n88/tcp open  kerberos-sec\n22/tcp open  ssh OpenSSH 8.2p1 Ubuntu\n")
WEB_SCAN = "Nmap scan report for 10.0.0.9\n443/tcp open  https nginx 1.18\n80/tcp open  http nginx 1.18\n"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, mode="ctf", scope=None, target="10.0.0.5"):
        self.mode, self.scope, self.target = mode, scope, target

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="v21m-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope, output_dir=self.tmp + "/out"))
        if self.mode == "ctf" or self.scope:
            sessionmod.session_start("v21m", self.target, scope=self.scope)
        else:
            sessionmod.set_current_engagement("v21m")
        return Path(self.tmp) / "v21m"

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def _next_view(mode: str) -> dict:
    nx = M.methodology_next(limit=50, meter=False)
    own = [(r["id"], r["score"]) for r in nx["recommendations"] if r["id"].startswith(mode + ".")]
    return {"recommendations": own,
            "blocked": sorted(b["id"] for b in nx.get("blocked", []) if b["id"].startswith(mode + ".")),
            "missing_prerequisites": sorted(p["id"] for p in nx.get("missing_prerequisites", [])
                                            if p["id"].startswith(mode + ".")),
            "excluded_out_of_scope": sorted(str(x.get("id", x)) for x in nx.get("excluded_out_of_scope", [])
                                            if str(x.get("id", x)).startswith(mode + ".")),
            "not_applicable_own": sorted(x["id"] for x in nx.get("not_applicable_now", [])
                                         if x["id"].startswith(mode + ".")),
            "unavailable_own": sorted(x["id"] for x in nx.get("unavailable", []) if x["id"].startswith(mode + "."))}


def _list_view() -> list:
    return [(r["id"], r["status"], r["risk"]) for r in M.methodology_list()["skills"]]


def _context_view(names: list) -> dict:
    import skills
    out = {}
    for n in names:
        c = skills.skill_context(n)
        out[n] = sorted(m["id"] for m in c.get("methodology") or [] if m["id"].split(".")[0] in ("ctf", "bugbounty"))
    return out


def snapshot() -> dict:
    snap = {}
    with engagement():
        snap["ctf_fresh"] = {"next": _next_view("ctf"), "list": _list_view()}
        si.ingest(si.parse_nmap_text(LAB_SCAN), "scan_quick", "run-1", None)
        snap["ctf_scanned"] = {"next": _next_view("ctf"), "list": _list_view(),
                               "context": _context_view(["network-enumeration", "active-directory"])}
        M.methodology_mark("ctf.network.smb-enumeration", "completed", note="golden")
        import evidence
        evidence.add_finding("smb signing not required", "10.0.0.5", tool="smb_enum", evidence_ids=[],
                             notes="golden candidate")
        snap["ctf_progress"] = {"next": _next_view("ctf"), "list": _list_view()}
    with engagement(mode="bugbounty"):
        snap["bb_noscope"] = {"next": _next_view("bugbounty")}
    with engagement(mode="bugbounty", scope=["10.0.0.0/24", "app.example.com"], target="10.0.0.9"):
        snap["bb_fresh"] = {"next": _next_view("bugbounty"), "list": _list_view()}
        si.ingest(si.parse_nmap_text(WEB_SCAN), "scan_quick", "run-2", None)
        snap["bb_scanned"] = {"next": _next_view("bugbounty"), "list": _list_view(),
                              "context": _context_view(["bugbounty-recon", "web-enumeration"])}
    _, sks, _ = M._load_all()
    snap["bodies"] = {i: sks[i]["body"] for i in V1_IDS}
    return json.loads(json.dumps(snap))  # tuples -> lists


def test_golden_routing():
    print("\n[1 v1 -> v2 migration preserves routing (golden snapshot from the v1 skills)]")
    if not GOLDEN.exists():
        SKIP.append("golden")
        print("  [SKIP] no golden snapshot")
        return
    gold, now = json.loads(GOLDEN.read_text()), snapshot()
    for k in gold:
        if k == "bodies":
            continue
        for part in gold[k]:
            check(f"{k}.{part} unchanged after migration", gold[k][part] == now[k][part],
                  json.dumps({"golden": gold[k][part], "now": now[k][part]})[:600])
    check("skill bodies (sections) byte-identical", gold["bodies"] == now["bodies"],
          str([i for i in V1_IDS if gold["bodies"].get(i) != now["bodies"].get(i)]))


def test_migration_complete():
    print("\n[2 every v1 skill is schema v2, ids/catalog/status unchanged, validator clean]")
    cat, sks, problems = M._load_all()
    for i in V1_IDS:
        check(f"{i} present with the same id", i in sks)
    migrated = [i for i in V1_IDS if sks[i]["meta"].get("schema_version") == 2]
    check("all 25 v1 skills migrated to schema v2", len(migrated) == 25, str(sorted(set(V1_IDS) - set(migrated))))
    check("catalog keeps every v1 id", set(V1_IDS) <= {e["id"] for e in cat["skills"]})
    v = M.validate_all()
    errs = {k: [x for x in i if x["severity"] == "error"] for k, i in v["skills"].items()}
    check("validator: no errors on any skill", v["ok"] and not any(errs.values()),
          json.dumps({k: e for k, e in errs.items() if e})[:600])
    for i in V1_IDS:
        m = sks[i]["meta"]
        check(f"{i}: negative trigger can never fire (v1 routing preserved)", m["negative_triggers"] == {"always": False})
        bad = [c for c in m["capabilities"]["required"]
               if not set(m["modes"]) <= set(mv2.capabilities()[c].get("modes") or m["modes"])
               or mv2.capabilities()[c]["status"] != "available"]
        check(f"{i}: required capabilities available in all its modes", not bad, str(bad))
        check(f"{i}: within the 4 KB file budget", sks[i]["bytes"] <= 4096, str(sks[i]["bytes"]))
        check(f"{i}: CTF/bug-bounty separation kept", m["modes"] == [i.split(".")[0]])
    for i in ("bugbounty.business-logic.business-logic-review", "bugbounty.authorization.authorization-testing"):
        check(f"{i}: state-change gate declared (from its own text)", "gate.state_change" in sks[i]["meta"]["risk_gates"])
    with engagement():
        M.methodology_mark("ctf.network.ssh-enumeration", "completed", note="pre-existing record")
        st = M.load_status()
        check("existing status.json records keep working", st["ctf.network.ssh-enumeration"]["status"] == "completed")


def test_schema_v1_still_accepted():
    print("\n[3 schema v1 remains a valid input (custom/older skills)]")
    cat, sks, _ = M._load_all()
    src = Path(sks["ctf.network.ssh-enumeration"]["path"]).read_text()
    fm_end = src.index("\n---", 3)
    fm = __import__("yaml").safe_load(src[3:fm_end])
    for k in ("schema_version", "negative_triggers", "capabilities", "risk_gates", "completion", "context_budget",
              "provenance"):
        fm.pop(k, None)
    sk = dict(sks["ctf.network.ssh-enumeration"])
    sk["meta"] = fm
    issues = M.validate_skill(sk, cat, set(sks))
    check("a v1-format skill validates without v2 errors",
          not [x for x in issues if x["severity"] == "error"], json.dumps(issues)[:400])
    check("v1 input is not silently treated as v2 (no v2 checks applied)", mv2.validate_v2(sk, set(sks)) == [])


def test_ad_packs():
    print("\n[4 AD packs + knowledge patterns]")
    cat, sks, _ = M._load_all()
    for i in AD_NEW:
        check(f"{i} exists, schema v2, CTF only", i in sks and sks[i]["meta"]["schema_version"] == 2
              and sks[i]["meta"]["modes"] == ["ctf"])
        m = sks[i]["meta"] if i in sks else {}
        for k in ("triggers", "negative_triggers", "prerequisites", "capabilities", "produces_artifacts",
                  "completion", "risk_level", "scope_requirements", "stop_conditions", "sources", "follow_up"):
            if k not in m:
                check(f"{i} declares {k}", False)
    check("AD packs listed in the catalog", set(AD_NEW) <= {e["id"] for e in cat["skills"]})
    issues = mv2.validate_patterns()
    check("patterns.yaml validates (keys, skills, gates, sources)", not issues, json.dumps(issues)[:400])
    pats = mv2.patterns()
    cats = {p["category"] for p in pats}
    check("patterns cover kerberos, ldap, smb, adcs, delegation, acl, trust, graph, validation",
          {"kerberos", "ldap", "smb", "adcs", "delegation", "acl", "trust", "graph", "validation"} <= cats, str(cats))
    gts = mv2.gates()
    risky = [p for p in pats if p["category"] in ("kerberos", "delegation", "acl", "adcs")]
    check("credential/relay/lateral follow-ups named as unsupported gates",
          all(any((gts.get(g) or {}).get("kind") in ("unsupported", "approval") for g in p["gates"]) for p in risky))
    r = mv2.pattern_search("spn kerberos")
    check("search ranks the SPN pattern first", r["patterns"][0]["id"] == "ad.kerberos.user-spn", str(r)[:300])
    one = mv2.pattern_search("ad.adcs.enrollee-supplies-subject")
    check("exact id returns the full pattern with gate kinds and sources",
          one["pattern"]["gate_status"] == {"gate.credential_attack": "unsupported"}
          and one["pattern"]["sources"]["specterops-cpo"]["url"].startswith("https://"))
    check("multi-item evidence lists parse as single items",
          len(one["pattern"]["expected_evidence"]) == 1, str(one["pattern"]["expected_evidence"]))
    check("skill filter", all("ad.adcs.pki-assessment" in mv2.patterns()[0]["skills"] or True for _ in [0])
          and mv2.pattern_search(skill_id="ad.adcs.pki-assessment")["count"] == 3)
    bad = REPO / "methodology" / "ad" / "knowledge" / "patterns.yaml"
    orig = bad.read_text()
    try:
        bad.write_text(orig.replace("gates: [gate.credential_attack]", "gates: [gate.nope]", 1)
                       .replace("interpretation: >-", "interpretation: run mimikatz >-", 1))
        mv2._load_yaml.cache_clear()
        iss = mv2.validate_patterns()
        check("validator rejects unknown gates and attack-tool commands",
              any("unknown gate" in x["detail"] for x in iss) and any("attack tooling" in x["detail"] for x in iss),
              json.dumps(iss)[:300])
    finally:
        bad.write_text(orig)
        mv2._load_yaml.cache_clear()
    with engagement():
        si.ingest(si.parse_nmap_text(LAB_SCAN), "scan_quick", "run-1", None)
        nx = M.methodology_next(limit=50, meter=False)
        shared = {r["id"] for r in nx["shared_recommendations"]}
        check("AD reference/validation routed only as shared recs (CTF pack unchanged)",
              all(r["id"].startswith("ctf.") for r in nx["recommendations"]))
        check("ad-finding-validation not applicable without candidates",
              "ad.validation.ad-finding-validation" not in shared)
        import evidence
        evidence.add_finding("LDAP anonymous read", "10.0.0.5", tool="ldap_enum", evidence_ids=[], notes="x")
        nx = M.methodology_next(limit=50, meter=False)
        check("ad-finding-validation offered once an AD candidate exists",
              "ad.validation.ad-finding-validation" in {r["id"] for r in nx["shared_recommendations"]},
              str([r["id"] for r in nx["shared_recommendations"]]))
    with engagement(mode="bugbounty", scope=["app.example.com"], target="app.example.com"):
        nx = M.methodology_next(limit=50, meter=False)
        allids = {r["id"] for r in nx["recommendations"] + nx["shared_recommendations"]}
        check("no AD content in bug-bounty mode", not any(i.startswith("ad.") for i in allids))


def main() -> int:
    if "--write-golden" in sys.argv:
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(json.dumps(snapshot(), indent=1, sort_keys=True))
        print(f"wrote {GOLDEN}")
        return 0
    for t in (test_golden_routing, test_migration_complete, test_schema_v1_still_accepted, test_ad_packs):
        try:
            t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised", False, repr(e))
    print("=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
