#!/usr/bin/env python3
"""V2 Phase 3 — universal skill schema, registries, routing, gates, DAG workflows (no pytest).

Covers: schema-v2 validation (positive + crafted negative fixtures), capability
and gate registries, negative triggers, unavailable capabilities, gate surfacing
(approval vs unsupported), workflow DAG state + manual node marks kept in the
existing status store, progressive loading (routing metadata hidden), native
skill registry consistency, and provenance (no upstream text in V2 skills).
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import methodology as M  # noqa: E402
import methodology_v2 as V  # noqa: E402
import session as sessionmod  # noqa: E402
import trace as tracemod  # noqa: E402
from config import load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []
V2_PACKS = ("core", "validation", "reporting", "web", "ad", "network")


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


class engagement:
    def __init__(self, mode="ctf", target="127.0.0.1", scope=None):
        self.mode, self.target, self.scope = mode, target, scope

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="v2sk-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))
        sessionmod.session_start("v2sk", self.target, scope=self.scope)
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def v2_skills() -> dict:
    _, skills, _ = M._load_all()
    return {k: v for k, v in skills.items() if v["meta"].get("schema_version") == 2}


# ====================================================================== validation


def test_catalog_valid():
    print("\n[1 catalog + registries validate]")
    v = M.validate_all()
    check("methodology catalog validates (0 errors)", v["errors"] == 0,
          json.dumps({k: i for k, i in v["skills"].items() if i})[:600])
    check("no catalog problems", not v["problems"], str(v["problems"]))
    check("capability/gate registries validate", V.validate_registries() == [], str(V.validate_registries()))
    sk = v2_skills()
    check("V2 skill packs present (>= 15 schema-v2 skills)", len(sk) >= 15, str(len(sk)))
    check("every V2 pack represented", {s.split(".")[0] for s in sk} >= set(V2_PACKS), str(sorted(sk)))
    # V2.1 supersedes "v1 skills untouched": the 25 v1 skills are migrated to schema v2 with ids and bodies
    # unchanged; routing equivalence is proven against a golden snapshot in tests/test_v21_ad_migration.py
    allsk = M._load_all()[1]
    v1_ids = [i for i in allsk if i.startswith(("ctf.", "bugbounty."))]
    check("the 25 v1 skills keep their ids and are all schema v2 (V2.1 migration)",
          len(v1_ids) == 25 and all(allsk[i]["meta"].get("schema_version") == 2 for i in v1_ids), str(len(v1_ids)))
    for sid, s in sk.items():
        m = s["meta"]
        if not (m.get("negative_triggers") is not None and m.get("capabilities") and "risk_gates" in m
                and m.get("completion") and m.get("provenance")):
            check(f"{sid} has the v2 routing fields", False)
    check("all V2 skills carry routing fields", True)
    ids = set(M._load_all()[1])
    for sid, s in sk.items():
        for f in s["meta"].get("follow_up", []):
            if f not in ids:
                check(f"{sid} follow_up {f} exists", False)
    check("all V2 follow_ups resolve", True)


def _issues(meta_patch: dict, body: str | None = None, base: str = "web.client.cors-csrf-framing") -> list:
    _, skills, _ = M._load_all()
    sk = copy.deepcopy(skills[base])
    for k, v in meta_patch.items():
        if v is None:
            sk["meta"].pop(k, None)
        else:
            sk["meta"][k] = v
    if body is not None:
        sk["body"] = body
    cat = M.load_catalog()
    return [i for i in M.validate_skill(sk, cat, set(skills)) if i["severity"] == "error"]


def test_schema_negative_fixtures():
    print("\n[2 schema v2 rejects bad skills]")
    good = _issues({})
    check("baseline fixture valid", good == [], str(good))
    n = lambda i, i2: {"id": i, "kind": "manual", "text": "x", "depends_on": i2}
    cyc = _issues({"workflow": {"nodes": [n("a", ["b"]), n("b", ["a"])]}, "completion": {"nodes": ["a"]}})
    check("cycle rejected", any("cycle" in x["detail"] for x in cyc), str(cyc))
    unk = _issues({"workflow": {"nodes": [n("a", ["zz"])]}, "completion": {"nodes": ["a"]}})
    check("unknown dependency rejected", any("unknown dependency" in x["detail"] for x in unk))
    badtool = _issues({"workflow": {"nodes": [{"id": "a", "kind": "tool", "text": "x", "tool": "sqlmap"}]},
                       "completion": {"nodes": ["a"]}})
    check("unregistered tool node rejected", any("sqlmap" in x["detail"] for x in badtool))
    ug = _issues({"workflow": {"nodes": [{"id": "a", "kind": "gate", "text": "x",
                                          "gate": "gate.credential_attack"}]}, "completion": {"nodes": ["a"]}})
    check("unsupported gate cannot be a workflow step", any("unsupported gate" in x["detail"] for x in ug))
    cap = _issues({"capabilities": {"required": ["cred.spray"]}})
    check("required unsupported capability rejected", any("unsupported" in x["detail"] for x in cap))
    capu = _issues({"capabilities": {"required": ["no.such"]}})
    check("unknown capability rejected", any("unknown capability" in x["detail"] for x in capu))
    hi = _issues({"risk_level": "high", "risk_gates": []})
    check("high risk without gate rejected", any(x["code"] == "gate" for x in hi))
    bb = _issues({"risk_gates": ["gate.credential_attack"]})
    check("bug-bounty skill cannot reference credential gate", any("bug-bounty" in x["detail"] for x in bb))
    miss = _issues({"negative_triggers": None})
    check("v2 requires negative_triggers", any("negative_triggers" in x["detail"] for x in miss))
    big = _issues({}, body="## Objectives\n" + "x" * 5000)
    check("oversized v2 body rejected", any(x["code"] == "size" for x in big))
    comp = _issues({"completion": {"nodes": ["nope"]}})
    check("completion node must exist", any(x["code"] == "completion" for x in comp))
    idp = _issues({"id": "evil.x.y"})
    check("id prefix outside packs rejected", any(x["code"] in ("schema", "id") for x in idp))
    dep = _issues({"deprecated": {"since": "2.0.0", "reason": "r", "superseded_by": "nope.a.b"}})
    check("deprecated superseded_by must exist", any(x["code"] == "deprecated" for x in dep))


def test_registry_policy():
    print("\n[3 capability + gate registry policy]")
    caps, gts = V.capabilities(), V.gates()
    for cls in ("cred.spray", "cred.brute", "cred.crack", "relay.ntlm", "coerce.auth", "lateral.move",
                "postex.any", "injection.automation", "dos.any"):
        c = caps.get(cls) or {}
        check(f"{cls} unsupported with no tool", c.get("status") == "unsupported" and not c.get("tools"))
    for g in ("gate.credential_attack", "gate.relay_coercion", "gate.lateral_movement", "gate.post_exploitation"):
        check(f"{g} is unsupported-kind", (gts.get(g) or {}).get("kind") == "unsupported")
    check("oob gate is config-kind (operator server)", gts["gate.oob_interaction"]["kind"] == "config")
    import server
    names = set(server.mcp._tool_manager._tools)
    missing = sorted(t for c in caps.values() if c.get("status") in ("available", "v2") for t in c.get("tools", [])
                     if t not in names)
    check("every available/v2 capability tool is a registered MCP tool", not missing, str(missing))
    check("V2 tool list matches server registrations", not (V.V2_TOOLS - names), str(sorted(V.V2_TOOLS - names)))


# ====================================================================== routing


def _next(**kw):
    return M.methodology_next(limit=50, meter=False, **kw)


def test_routing_ctf():
    print("\n[4 routing: negative triggers, unavailable capabilities, gates (CTF)]")
    with engagement():
        out = _next()
        check("mode's own pack stays in recommendations (v1 contract)",
              all(r["id"].startswith("ctf.") for r in out["recommendations"]))
        rec = {r["id"]: r for r in out["recommendations"] + out["shared_recommendations"]}
        na = {x["id"]: x["reason"] for x in out.get("not_applicable_now", [])}
        check("kickoff recommended on a fresh engagement", "core.engagement.kickoff" in rec, str(list(rec))[:300])
        check("race-condition not applicable without state-changing endpoints",
              "web.logic.race-condition-assessment" in na, str(na)[:300])
        check("negative trigger reason reported", "negative trigger" in na.get(
            "web.logic.race-condition-assessment", ""))
        check("finding-gate not applicable without candidates", "validation.finding.finding-gate" in na)
        check("bug-bounty-only content never routed in CTF", not any(i.startswith("bugbounty.") for i in rec))
        check("routing executes nothing", not [e for e in tracemod.list_events() if e.get("kind") == "execution"])
        k = rec.get("core.engagement.kickoff", {})
        check("workflow pointer offered", "methodology_route" in k.get("workflow", ""))


def test_routing_with_state():
    print("\n[5 routing reacts to engagement state]")
    with engagement():
        import service_inventory as si
        si.ingest(si.parse_nmap_text("Nmap scan report for 127.0.0.1\n389/tcp open  ldap\n"
                                     "445/tcp open  microsoft-ds Microsoft Windows Server\n88/tcp open  kerberos-sec\n"),
                  "scan_quick", "run-scan-v2", None)
        tracemod.finalize_tool("scan_quick", "127.0.0.1", {}, {"status": "ran", "result": {
            "cmd": ["nmap"], "returncode": 0, "stdout": ""}})
        ctx = M.Context(None)
        check("fixture services ingested", len(ctx.services) == 3, str(ctx.services)[:200])
        out = _next()
        rec = {r["id"]: r for r in out["recommendations"] + out["shared_recommendations"]}
        un = {x["id"]: x["reason"] for x in out.get("unavailable", [])}
        check("AD methodology recommended with AD indicators", "ad.engagement.ad-methodology" in rec, str(list(rec)))
        check("attack-path analysis unavailable (planned capability)", "ad.analysis.attack-paths" in un, str(un))
        ad = rec.get("ad.engagement.ad-methodology", {})
        check("unsupported gates surfaced as never_offered",
              {"gate.credential_attack", "gate.relay_coercion", "gate.lateral_movement"} <= set(ad.get("never_offered", [])))
        calls = " ".join(a["suggested_call"] for r in rec.values() for a in r.get("actions", []))
        check("no credential/relay/lateral tool ever suggested",
              not re.search(r"(?i)spray|kerberoast|relay|psexec|hashcat|hydra", calls), calls[:200])
        check("kickoff no longer applicable after a scan", "core.engagement.kickoff" not in rec)


def test_routing_bugbounty():
    print("\n[6 routing in bug bounty: fail-closed scope; approval gates surfaced]")
    with engagement(mode="bugbounty", target="app.example.test", scope=["app.example.test"]):
        out = _next()
        rec = {r["id"]: r for r in out["recommendations"] + out["shared_recommendations"]}
        check("no CTF/AD content in bug bounty", not any(i.startswith(("ctf.", "ad.")) for i in rec), str(list(rec)))
        for r in rec.values():
            if r.get("never_offered"):
                check(f"{r['id']}: bug-bounty skill has no unsupported gate", False, str(r["never_offered"]))
        check("bug-bounty routing has no unsupported gates", True)


def test_workflow():
    print("\n[7 workflow DAG state + manual node marks]")
    with engagement():
        w = V.workflow_plan("core.engagement.kickoff")
        check("workflow plan ok", w["status"] == "ok", str(w)[:200])
        check("only the root node runnable first", [n["node"] for n in w["runnable_now"]] == ["mode"],
              str(w["runnable_now"]))
        check("plan executes nothing", w["executed"] is False)
        r = V.mark_node("core.engagement.kickoff", "mode", "completed", note="ctf confirmed")
        check("mark_node ok", r["status"] == "ok")
        w = V.workflow_plan("core.engagement.kickoff")
        check("dependent node becomes runnable", [n["node"] for n in w["runnable_now"]] == ["scope"])
        st = json.loads((sessionmod.engagement_dir(None) / "methodology" / "status.json").read_text())
        check("node marks live in the existing status.json",
              st["core.engagement.kickoff"]["nodes"]["mode"]["status"] == "completed")
        files = sorted(p.name for p in (sessionmod.engagement_dir(None) / "methodology").iterdir())
        check("no extra methodology store created", set(files) <= {"status.json", "status.lock"}, str(files))
        check("bad node rejected", V.mark_node("core.engagement.kickoff", "zz", "completed")["status"] == "error")
        check("bad status rejected", V.mark_node("core.engagement.kickoff", "mode", "done")["status"] == "error")
        f = V.workflow_plan("web.input.file-and-path-handling")
        V.mark_node("web.input.file-and-path-handling", "map", "completed")
        f = V.workflow_plan("web.input.file-and-path-handling")
        check("gate node waits for the operator",
              [g["node"] for g in f["awaiting_operator_gate"]] == ["gate"] and
              f["awaiting_operator_gate"][0]["gate_kind"] == "approval", str(f["awaiting_operator_gate"]))
        check("node behind a gate is not runnable", "probe" not in [n["node"] for n in f["runnable_now"]])
        tracemod.finalize_tool("http_repeat", "http://127.0.0.1/", {}, {"status": "ran", "result": {}})
        c = V.workflow_plan("web.client.cors-csrf-framing")
        check("tool node derived completed from the trace", c["nodes"]["cors"]["status"] == "completed",
              str(c["nodes"]))
        check("workflow complete when completion nodes done", c["workflow_complete"] is True)
        e = V.workflow_plan("ad.analysis.attack-paths")
        check("skill without workflow -> clear error", e["status"] == "error")


def test_progressive_loading():
    print("\n[8 progressive loading]")
    with engagement():
        s = M.methodology_show("validation.finding.finding-gate")
        check("routing-only metadata hidden from methodology_show",
              not any(k in s["meta"] for k in V.ROUTING_ONLY) and "_routing_metadata" in s["meta"])
        check("body still returned", "## Objectives" in s["body"])
        lst = M.methodology_list()
        check("methodology_list stays level-1 (no bodies)", all("body" not in r for r in lst["skills"]))
        check("shared V2 packs only counted at L1", lst["shared"]["count"] >= 15 and
              all(r["id"].startswith("ctf.") for r in lst["skills"]))
        sh = M.methodology_list(mode="shared")
        check("shared view lists V2 skills on demand", sh["count"] == lst["shared"]["count"]
              and not any(r["id"].startswith(("ctf.", "bugbounty.")) for r in sh["skills"]))
        check("L1 list within the 6 KB budget", len(json.dumps(lst)) < 6000, str(len(json.dumps(lst))))


def test_native_registry():
    print("\n[9 native skill registry]")
    import skills
    v = skills.skills_validate()
    check("native skill registry validates with V2 ids", v.get("ok", v.get("status") == "ok"), json.dumps(v)[:400])
    reg = skills.load_registry()
    used = {m for e in reg.values() for m in e.get("methodology") or []}
    missing = sorted(set(v2_skills()) - used)
    check("every V2 skill reachable from a native skill", not missing, str(missing))


def test_provenance():
    print("\n[10 provenance: no upstream text in V2 skills]")
    src = Path.home() / "Dokumentumok" / "engramsec-research" / "sources"
    if not src.exists():
        return skip("upstream overlap", "research sources not present")

    def shingles(t, n=10):
        w = re.findall(r"[a-z0-9]+", t.lower())
        return {" ".join(w[i:i + n]) for i in range(len(w) - n + 1)}
    ours = {}
    for sid, s in v2_skills().items():
        ours[sid] = shingles(Path(s["path"]).read_text())
    up = set()
    n_files = 0
    for p in src.rglob("*.md"):
        try:
            up |= shingles(p.read_text(errors="ignore"))
            n_files += 1
        except OSError:
            pass
    hits = {sid: len(sh & up) for sid, sh in ours.items() if sh & up}
    check(f"no 10-word overlap with {n_files} upstream Markdown files", not hits, str(hits))
    for sid, s in v2_skills().items():
        if not any(p["decision"] == "ORIGINAL" for p in s["meta"]["provenance"]):
            check(f"{sid} declares ORIGINAL provenance", False)
        owasp = any(x["id"].startswith("owasp") for x in s["meta"]["sources"])
        want = "CC-BY-SA-4.0" if owasp else "LicenseRef-pentest-mcp-original"
        if s["meta"]["license"]["spdx"] != want or "original" not in s["meta"]["license"]["attribution"].lower():
            check(f"{sid} licence {want} with original-wording attribution", False)
    check("V2 licences follow the v1 convention (OWASP-citing -> CC-BY-SA, wording original)", True)


def test_taxonomy():
    print("\n[11 WSTG taxonomy: ids + owners only]")
    import yaml
    t = yaml.safe_load((REPO / "methodology/taxonomy/wstg.yaml").read_text())
    ids = set(M._load_all()[1])
    check("12 WSTG categories", len(t["categories"]) == 12)
    bad = [o for c in t["categories"].values() for o in c["owners"] if o not in ids]
    check("every owner skill exists", not bad, str(bad))
    raw = (REPO / "methodology/taxonomy/wstg.yaml").read_text()
    check("no prose copied (only ids/links)", max(len(ln) for ln in raw.splitlines()) < 160)


def main() -> int:
    os.environ.pop("PENTEST_MCP_ENGAGEMENT", None)
    for t in (test_catalog_valid, test_schema_negative_fixtures, test_registry_policy, test_routing_ctf,
              test_routing_with_state, test_routing_bugbounty, test_workflow, test_progressive_loading,
              test_native_registry, test_provenance, test_taxonomy):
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
