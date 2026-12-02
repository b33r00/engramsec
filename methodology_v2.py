"""EngramSec V2 — universal skill layer on top of the v1 methodology engine.

Provider-independent: skills are YAML-frontmatter Markdown under methodology/,
routing is declarative (methodology.evaluate), and nothing here executes a
tool. This module adds, without a second store:

  * capability + policy-gate registries (methodology/capabilities.yaml,
    methodology/policy_gates.yaml) and their validation;
  * schema-v2 validation (negative triggers, capabilities, DAG workflows,
    completion, gates, context budget, deprecation, provenance);
  * routing classification used by methodology_next: not_applicable (negative
    trigger), unavailable (capability planned/unsupported or tool group off),
    requires_approval (approval/config gates) — never auto-run;
  * workflow planning: DAG validation (acyclic, known deps) and per-node state
    (derived from the trace, or manual node marks kept in the SAME
    sessions/<slug>/methodology/status.json record).
"""
from __future__ import annotations

from functools import lru_cache
import re
from pathlib import Path
from typing import Optional

import yaml

ROOT = Path(__file__).resolve().parent / "methodology"
V2_MAX_FRONTMATTER = 6144
V2_MAX_BODY = 4096
NODE_STATUSES = ("not_started", "in_progress", "partially_completed", "completed", "blocked", "not_applicable")
# routing-only metadata: evaluated server-side, not sent to the model by default
ROUTING_ONLY = ("negative_triggers", "workflow", "completion", "provenance", "context_budget", "requires_artifacts",
                "produces_artifacts", "stop_conditions", "escalation")


class V2Error(RuntimeError):
    pass


@lru_cache(maxsize=8)
def _load_yaml(name: str, mtime: float) -> dict:  # mtime busts the cache on edit
    return yaml.safe_load((ROOT / name).read_text()) or {}


def capabilities() -> dict:
    p = ROOT / "capabilities.yaml"
    return (_load_yaml("capabilities.yaml", p.stat().st_mtime).get("capabilities") or {}) if p.exists() else {}


def gates() -> dict:
    p = ROOT / "policy_gates.yaml"
    return (_load_yaml("policy_gates.yaml", p.stat().st_mtime).get("gates") or {}) if p.exists() else {}


def registered_tools() -> set:
    """Every MCP tool name the server can register (default + optional groups)."""
    import methodology as M
    return set(M.KNOWN_TOOLS) | set(V2_TOOLS)


# MCP tools added in V2 (kept here so capability validation does not import server.py)
V2_TOOLS = {"wordlist_catalog", "methodology_route", "scope_show", "scope_check",
            "scope_validate", "evidence_verify", "evidence_manifest", "session_status", "hypothesis_add",
            "checkpoint_create", "config_status", "adapter_run", "burp_bridge", "platform"}


# ====================================================================== registry validation


def validate_registries() -> list[dict]:
    issues = []
    caps, gts = capabilities(), gates()
    tools = registered_tools()
    for cid, c in caps.items():
        st = c.get("status")
        if st not in ("available", "v2", "planned", "unsupported"):
            issues.append({"severity": "error", "code": "capability", "detail": f"{cid}: bad status {st!r}"})
        if c.get("gate") and c["gate"] not in gts:
            issues.append({"severity": "error", "code": "capability", "detail": f"{cid}: unknown gate {c['gate']}"})
        if st in ("available", "v2"):
            if not c.get("tools"):
                issues.append({"severity": "error", "code": "capability", "detail": f"{cid}: no implementing tool"})
            for t in c.get("tools") or []:
                if t not in tools:
                    issues.append({"severity": "error", "code": "capability",
                                   "detail": f"{cid}: tool {t!r} is not a registered MCP tool"})
        if st == "unsupported":
            if c.get("tools"):
                issues.append({"severity": "error", "code": "capability",
                               "detail": f"{cid}: unsupported capability must not list tools"})
            if (gts.get(c.get("gate")) or {}).get("kind") != "unsupported":
                issues.append({"severity": "error", "code": "capability",
                               "detail": f"{cid}: unsupported capability needs an unsupported-kind gate"})
    for gid, g in gts.items():
        if g.get("kind") not in ("approval", "config", "unsupported"):
            issues.append({"severity": "error", "code": "gate", "detail": f"{gid}: bad kind {g.get('kind')!r}"})
    return issues


def _dag_issues(wf: dict, skill_ids: set, tools: set, gts: dict, caps: dict) -> list[str]:
    nodes = wf.get("nodes") or []
    ids = [n["id"] for n in nodes]
    out = []
    if len(ids) != len(set(ids)):
        out.append("duplicate workflow node ids")
    known = set(ids)
    for n in nodes:
        for d in n.get("depends_on") or []:
            if d not in known:
                out.append(f"node {n['id']}: unknown dependency {d!r}")
        k = n["kind"]
        if k == "tool" and n.get("tool") not in tools:
            out.append(f"node {n['id']}: tool {n.get('tool')!r} is not a registered MCP tool")
        if k == "skill" and n.get("skill") not in skill_ids:
            out.append(f"node {n['id']}: skill {n.get('skill')!r} not in catalog")
        if k == "gate" and n.get("gate") not in gts:
            out.append(f"node {n['id']}: unknown gate {n.get('gate')!r}")
        if n.get("capability") and n["capability"] not in caps:
            out.append(f"node {n['id']}: unknown capability {n['capability']!r}")
        if k == "gate" and (gts.get(n.get("gate")) or {}).get("kind") == "unsupported":
            out.append(f"node {n['id']}: an unsupported gate cannot be a workflow step")
    # Kahn: acyclic
    deps = {n["id"]: set(n.get("depends_on") or []) & known for n in nodes}
    ready = [i for i, d in deps.items() if not d]
    seen = 0
    while ready:
        i = ready.pop()
        seen += 1
        for j, d in deps.items():
            if i in d:
                d.discard(i)
                if not d:
                    ready.append(j)
    if seen != len(nodes):
        out.append("workflow has a dependency cycle")
    return out


def validate_v2(sk: dict, all_ids: set) -> list[dict]:
    """Extra checks for schema_version 2 skills (called by methodology.validate_skill)."""
    m = sk["meta"]
    if m.get("schema_version") != 2:
        return []
    issues = []
    caps, gts, tools = capabilities(), gates(), registered_tools()

    def err(code, detail):
        issues.append({"severity": "error", "code": code, "detail": detail})

    for key in ("negative_triggers", "capabilities", "risk_gates", "completion", "context_budget", "provenance"):
        if key not in m:
            err("v2-required", f"schema v2 requires {key!r}")
    for cid in ((m.get("capabilities") or {}).get("required") or []) + ((m.get("capabilities") or {}).get("optional") or []):
        if cid not in caps:
            err("capability", f"unknown capability {cid!r}")
    for cid in (m.get("capabilities") or {}).get("required") or []:
        if (caps.get(cid) or {}).get("status") == "unsupported":
            err("capability", f"required capability {cid!r} is unsupported — a skill must not depend on it")
    for g in m.get("risk_gates") or []:
        if g not in gts:
            err("gate", f"unknown gate {g!r}")
    if m.get("risk_level") == "high" and not m.get("risk_gates"):
        err("gate", "risk_level high requires at least one risk gate")
    # a bug-bounty default must never carry a credential/lateral/post-ex gate
    bad = {"gate.credential_attack", "gate.relay_coercion", "gate.lateral_movement", "gate.post_exploitation",
           "gate.exploitation", "gate.destructive", "gate.credentialed_collection"}
    if "bugbounty" in (m.get("modes") or []) and bad & set(m.get("risk_gates") or []):
        err("gate", f"bug-bounty skill references unsupported gate(s) {sorted(bad & set(m.get('risk_gates')))}")
    wf = m.get("workflow")
    if wf:
        for d in _dag_issues(wf, all_ids, tools, gts, caps):
            err("workflow", d)
        comp = (m.get("completion") or {}).get("nodes") or []
        wids = {n["id"] for n in wf["nodes"]}
        for c in comp:
            if c not in wids:
                err("completion", f"completion node {c!r} not in workflow")
    if sk.get("bytes", 0) > 4096:  # the v1 per-file budget still applies to v2 skills
        err("size", f"SKILL.md is {sk['bytes']} bytes (> 4096); move detail to references/")
    fm_bytes = len((sk.get("frontmatter_text") or "").encode())
    body_bytes = len((sk.get("body") or "").encode())
    if fm_bytes > V2_MAX_FRONTMATTER:
        err("size", f"v2 frontmatter is {fm_bytes} bytes (> {V2_MAX_FRONTMATTER})")
    if body_bytes > V2_MAX_BODY:
        err("size", f"v2 body is {body_bytes} bytes (> {V2_MAX_BODY}); move detail to references/")
    budget = (m.get("context_budget") or {}).get("skill_bytes")
    if budget and body_bytes > budget:
        err("context-budget", f"body {body_bytes} bytes exceeds declared budget {budget}")
    dep = m.get("deprecated")
    if dep and dep.get("superseded_by") and dep["superseded_by"] not in all_ids:
        err("deprecated", f"superseded_by {dep['superseded_by']!r} not in catalog")
    import methodology as M
    optional = set(getattr(M, "OPTIONAL_TOOLS", set()))  # opt-in groups (shell, htb...): same rule as v1
    for t in m.get("mcp_tools", []):
        if t not in tools and t not in optional:
            err("tool", f"unknown tool {t!r}")
    return issues


# ====================================================================== routing


def route(sk: dict, ctx) -> Optional[dict]:
    """V2 routing pre-check for one skill. Returns a classification dict that
    overrides the v1 recommendation, or None to continue with v1 logic.
    Never executes anything."""
    import methodology as M
    m = sk["meta"]
    sid = m["id"]
    if m.get("deprecated"):
        d = m["deprecated"]
        return {"class": "not_applicable", "id": sid,
                "reason": f"deprecated since {d['since']}: {d['reason']}"
                          + (f" — use {d['superseded_by']}" if d.get("superseded_by") else "")}
    neg = m.get("negative_triggers")
    if neg is not None:
        try:
            r = M.evaluate(neg, ctx)
        except M.MethodologyError as e:
            return {"class": "blocked", "id": sid, "reason": f"invalid negative trigger: {e}"}
        if r.ok is True:
            return {"class": "not_applicable", "id": sid,
                    "reason": "negative trigger matched: " + ("; ".join(r.reasons[:3]) or "condition true")}
    caps = capabilities()
    for cid in (m.get("capabilities") or {}).get("required") or []:
        c = caps.get(cid) or {}
        if c.get("status") in ("planned", "unsupported") or not c:
            return {"class": "unavailable", "id": sid,
                    "reason": f"required capability {cid} is {c.get('status', 'unknown')}"
                              + (f" ({c['notes']})" if c.get("notes") else "")}
        if ctx.mode not in (c.get("modes") or [ctx.mode]):
            return {"class": "unavailable", "id": sid, "reason": f"capability {cid} is not offered in {ctx.mode} mode"}
    return None


def gate_requirements(sk: dict, mode: str) -> list[dict]:
    """Gates a recommendation must surface (approval/config). Unsupported gates
    are surfaced too: their actions are never suggested."""
    gts = gates()
    out = []
    for g in (sk["meta"].get("risk_gates") or []):
        info = gts.get(g) or {}
        if info.get("modes") and mode not in info["modes"]:
            continue
        out.append({"gate": g, "kind": info.get("kind"), "requirement": info.get("approval") or info.get("applies")})
    return out


# ====================================================================== workflow


def workflow_plan(skill_id: str, engagement: Optional[str] = None) -> dict:
    """Per-node state of a v2 skill's DAG and the nodes runnable now.
    Node status: manual node mark (status.json) wins; tool nodes are derived
    from successful trace runs of that tool; skill nodes from the referenced
    skill's effective status. Nothing is executed."""
    import methodology as M
    cat, skills, _ = M._load_all()
    sk = skills.get(skill_id)
    if not sk:
        return {"status": "error", "message": f"unknown skill {skill_id}"}
    wf = sk["meta"].get("workflow")
    if not wf:
        return {"status": "error", "message": f"{skill_id} declares no workflow (schema v1 or linear skill)"}
    problems = _dag_issues(wf, set(skills), registered_tools(), gates(), capabilities())
    if problems:
        return {"status": "error", "message": "invalid workflow", "problems": problems}
    ctx = M.Context(engagement)
    stored = (ctx.status.get(skill_id) or {}).get("nodes") or {}
    gts = gates()
    state = {}
    for n in wf["nodes"]:
        nid = n["id"]
        if nid in stored:
            state[nid] = {"status": stored[nid]["status"], "source": "manual", "note": stored[nid].get("note")}
            continue
        st = "not_started"
        if n.get("when") is not None:
            try:
                if M.evaluate(n["when"], ctx).ok is False:
                    st = "not_applicable"
            except M.MethodologyError:
                st = "blocked"
        if st == "not_started" and n["kind"] == "tool":
            evs = [e for e in ctx.all_exec if e.get("tool") == M.TRACE_TOOL.get(n["tool"], n["tool"])]
            if any(e.get("status") == "ran" for e in evs):
                st = "completed"
            elif evs and all(e.get("status") == "denied" for e in evs):
                st = "blocked"
            elif evs:
                st = "in_progress"
        elif st == "not_started" and n["kind"] == "skill":
            ref = skills.get(n["skill"])
            if ref:
                tg = []
                try:
                    tg = M.evaluate(ref["meta"].get("triggers", True), ctx).targets
                except M.MethodologyError:
                    pass
                st, _ = M.effective_status(ctx.status.get(n["skill"]) or {}, M.derive_progress(ref, ctx, tg))
        state[nid] = {"status": st, "source": "derived"}
    done = {i for i, s in state.items() if s["status"] in ("completed", "not_applicable")}
    runnable, waiting, gated = [], [], []
    for n in wf["nodes"]:
        nid = n["id"]
        if state[nid]["status"] in ("completed", "not_applicable", "blocked"):
            continue
        deps = [d for d in n.get("depends_on") or [] if d not in done]
        item = {"node": nid, "kind": n["kind"], "text": n["text"]}
        for k in ("tool", "skill", "gate", "capability"):
            if n.get(k):
                item[k] = n[k]
        if deps:
            item["waiting_for"] = deps
            waiting.append(item)
        elif n["kind"] == "gate":
            g = gts.get(n["gate"]) or {}
            item["requirement"] = g.get("approval") or g.get("applies")
            item["gate_kind"] = g.get("kind")
            gated.append(item)
        else:
            runnable.append(item)
    comp_nodes = (sk["meta"].get("completion") or {}).get("nodes") or [n["id"] for n in wf["nodes"]
                                                                       if not n.get("optional")]
    complete = all(state[c]["status"] in ("completed", "not_applicable") for c in comp_nodes)
    return {"status": "ok", "skill": skill_id, "nodes": state, "runnable_now": runnable,
            "awaiting_operator_gate": gated, "waiting": waiting, "workflow_complete": complete,
            "completion_nodes": comp_nodes, "stop_conditions": sk["meta"].get("stop_conditions", []),
            "escalation": sk["meta"].get("escalation", []), "executed": False,
            "policy": "Plan only — nothing executed. Gate nodes need explicit operator approval; every tool call "
                      "still passes central scope/mode/rate policy."}


def mark_node(skill_id: str, node: str, status: str, note: Optional[str] = None,
              engagement: Optional[str] = None) -> dict:
    """Manual node status, stored inside the skill's existing status.json record."""
    import methodology as M
    import trace as tracemod
    if status not in NODE_STATUSES:
        return {"status": "error", "message": f"status must be one of {list(NODE_STATUSES)}"}
    _, skills, _ = M._load_all()
    sk = skills.get(skill_id)
    if not sk or not sk["meta"].get("workflow"):
        return {"status": "error", "message": f"{skill_id} has no workflow"}
    if node not in {n["id"] for n in sk["meta"]["workflow"]["nodes"]}:
        return {"status": "error", "message": f"unknown node {node!r}"}
    with M._locked_status(engagement) as data:
        if data is None:
            return {"status": "error", "message": "No active engagement. Call session_start() first."}
        rec = data.setdefault(skill_id, {"status": "not_started", "history": [], "finding_refs": [], "run_refs": []})
        nodes = rec.setdefault("nodes", {})
        prev = (nodes.get(node) or {}).get("status", "not_started")
        nodes[node] = {"status": status, "note": note, "updated_at": M._now()}
        rec.setdefault("history", []).append({"ts": M._now(), "node": node, "from": prev, "to": status, "note": note})
        if rec.get("status", "not_started") == "not_started" and status != "not_started":
            rec["status"] = "in_progress"
    tracemod.record_op("methodology_mark", "ran", {"skill": skill_id, "node": node, "from": prev, "to": status},
                       engagement=engagement)
    return {"status": "ok", "skill": skill_id, "node": node, "from": prev, "to": status}


def route_summary(mode: str) -> dict:
    """Capability/gate view for the current mode (methodology_route action=capabilities)."""
    caps, gts = capabilities(), gates()
    rows = {}
    for cid, c in caps.items():
        if c.get("modes") and mode not in c["modes"]:
            continue
        rows[cid] = {"status": c["status"], "tools": c.get("tools", []), "gate": c.get("gate")}
    return {"status": "ok", "mode": mode, "capabilities": rows,
            "gates": {g: {"kind": v.get("kind"), "applies": v.get("applies")} for g, v in gts.items()
                      if not v.get("modes") or mode in v["modes"]}}


# ---------------------------------------------------------------- V2.1 knowledge patterns
PATTERN_FILES = ("ad/knowledge/patterns.yaml",)
PATTERN_KEYS = ("id", "category", "technique", "preconditions", "indicators", "expected_evidence",
                "interpretation", "confidence_limits", "skills", "gates", "sources")
_EXPLOIT_WORDS = re.compile(r"(?i)\b(impacket|getuserspns|rubeus|mimikatz|certipy\s+req|secretsdump|ntlmrelayx|"
                            r"responder\s+-|hashcat|john\s+--|crackmapexec|netexec|psexec)\b")


def patterns() -> list[dict]:
    out = []
    for rel in PATTERN_FILES:
        p = ROOT / rel
        if p.exists():
            doc = _load_yaml(rel, p.stat().st_mtime)
            for x in doc.get("patterns") or []:
                out.append({**x, "_file": rel, "_sources": doc.get("sources") or {}})
    return out


def validate_patterns(skill_ids: Optional[set] = None) -> list[dict]:
    """Structure + references of every knowledge pattern (fail closed on unknown gates/skills)."""
    issues, seen = [], set()
    gts = gates()
    if skill_ids is None:
        import methodology as M
        skill_ids = set(M._load_all()[1])
    for rel in PATTERN_FILES:
        p = ROOT / rel
        if not p.exists():
            issues.append({"severity": "error", "code": "patterns", "detail": f"{rel} missing"})
            continue
        doc = _load_yaml(rel, p.stat().st_mtime)
        srcs = doc.get("sources") or {}
        for sid, src in srcs.items():
            if not str(src.get("url", "")).startswith("https://") or not src.get("license") or "retrieved" not in src:
                issues.append({"severity": "error", "code": "patterns",
                               "detail": f"source {sid}: url (https), license and retrieved are required"})
        if _EXPLOIT_WORDS.search(p.read_text()):
            issues.append({"severity": "error", "code": "patterns",
                           "detail": f"{rel}: tool/command names of attack tooling are not allowed in knowledge"})
        for x in doc.get("patterns") or []:
            pid = x.get("id", "?")
            miss = [k for k in PATTERN_KEYS if k not in x]
            if miss:
                issues.append({"severity": "error", "code": "patterns", "detail": f"{pid}: missing {miss}"})
            if pid in seen or not re.match(r"^ad\.[a-z0-9-]+\.[a-z0-9-]+$", str(pid)):
                issues.append({"severity": "error", "code": "patterns", "detail": f"{pid}: duplicate or bad id"})
            seen.add(pid)
            for s in x.get("skills") or []:
                if s not in skill_ids:
                    issues.append({"severity": "error", "code": "patterns", "detail": f"{pid}: unknown skill {s}"})
            for g in x.get("gates") or []:
                if g not in gts:
                    issues.append({"severity": "error", "code": "patterns", "detail": f"{pid}: unknown gate {g}"})
            for s in x.get("sources") or []:
                if s not in srcs:
                    issues.append({"severity": "error", "code": "patterns", "detail": f"{pid}: unknown source {s}"})
    return issues


def pattern_search(query: Optional[str] = None, skill_id: Optional[str] = None, category: Optional[str] = None,
                   limit: int = 10) -> dict:
    """Level-1 rows by default; a single exact id returns the full pattern (progressive loading)."""
    rows = patterns()
    if query and any(r["id"] == query for r in rows):
        r = next(r for r in rows if r["id"] == query)
        gts = gates()
        full = {k: v for k, v in r.items() if not k.startswith("_")}
        full["gate_status"] = {g: (gts.get(g) or {}).get("kind") for g in r.get("gates") or []}
        full["sources"] = {s: r["_sources"].get(s) for s in r.get("sources") or []}
        return {"status": "ok", "pattern": full,
                "note": "Knowledge only: no pattern authorizes testing; gates of kind 'unsupported' stay unavailable."}
    q = [t for t in re.split(r"\W+", (query or "").lower()) if t]
    hits = []
    for r in rows:
        if skill_id and skill_id not in (r.get("skills") or []):
            continue
        if category and r.get("category") != category:
            continue
        hay = " ".join(str(r.get(k)) for k in ("id", "category", "technique", "indicators", "interpretation")).lower()
        score = sum(hay.count(t) for t in q) if q else 1
        if score:
            hits.append((score, r))
    hits.sort(key=lambda x: (-x[0], x[1]["id"]))
    return {"status": "ok", "count": len(hits),
            "patterns": [{"id": r["id"], "category": r["category"], "technique": r["technique"],
                          "gates": r.get("gates") or []} for _, r in hits[:limit]],
            "hint": "methodology_route(action='patterns', query='<pattern id>') returns one full pattern."}
