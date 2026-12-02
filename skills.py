"""Native Claude Code skill integration & context budget (architecture Step 5).

Three disclosure levels:
  L1  CLAUDE.md (< 3 KB) + native skill frontmatter (name/description) —
      the only parts Claude Code keeps resident.
  L2  .claude/skills/<name>/SKILL.md — thin workflow entry points (< 3.5 KB).
      Each starts with skill_context(<name>).
  L3  methodology_show(<id>[, section|reference]) — the authoritative
      methodology (methodology/), loaded only for ids skill_context returns.

This module adds NO methodology content. It maps native skills onto the
existing engine via methodology/native_skills.yaml, derives relevance signals
from methodology.Context + methodology_next, checks the Step 4 artifact index
for reusable results before any scan is suggested, and meters skill loads
(Step 3). Nothing is ever executed.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

import yaml

import session as sessionmod
from config import get_config

ROOT = Path(__file__).resolve().parent
SKILLS_DIR = ROOT / ".claude" / "skills"
REGISTRY = ROOT / "methodology" / "native_skills.yaml"
CLAUDE_MD = ROOT / "CLAUDE.md"
BASELINE = ROOT / "references" / "context-baseline.json"
METH_DIR = ROOT / "methodology"
BODY_BUDGET = 3584            # bytes per native SKILL.md (L2)
CLAUDE_MD_BUDGET = 3072       # bytes (L1)
DESCRIPTION_MAX = 1024        # Claude Code skill description limit
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_FM_RE = re.compile(r"\A---\n(.*?)\n---\n?(.*)\Z", re.S)
# specificity order: the most targeted skill first
_ORDER = ["finding-validation", "active-directory", "api-security", "network-enumeration", "web-enumeration",
          "evidence-management", "reporting", "bugbounty-recon", "ctf-investigator", "engagement-manager"]
_SIGNAL_WEIGHT = {"candidate_findings": 60, "service_ldap": 55, "service_kerberos": 55, "smb_domain": 40,
                  "jwt_seen": 55, "api_endpoints": 50, "auth_endpoints": 30, "integrity_issues": 70,
                  "service_smb": 45, "service_ftp": 45, "service_ssh": 35, "service_smtp": 40, "service_snmp": 45,
                  "service_rdp": 40, "service_dns": 35, "no_services": 50, "service_http": 45, "web_endpoints": 30,
                  "verified_findings": 35, "findings_without_evidence": 40, "open_output_flags": 25,
                  "mode_ctf": 10, "mode_bugbounty": 10, "no_engagement": 100, "fresh_engagement": 20,
                  "resume": 60, "scope_missing": 100}


class SkillError(RuntimeError):
    pass


# ====================================================================== registry & native files


def load_registry() -> dict:
    try:
        data = yaml.safe_load(REGISTRY.read_text()) or {}
    except (OSError, yaml.YAMLError) as e:
        raise SkillError(f"native skill registry unreadable: {e}")
    skills = data.get("skills")
    if not isinstance(skills, dict):
        raise SkillError("native skill registry: 'skills' mapping missing")
    return skills


def parse_skill_file(path: Path) -> dict:
    """Parse a native SKILL.md: YAML frontmatter + body. Raises SkillError."""
    try:
        text = path.read_text()
    except OSError as e:
        raise SkillError(f"{path}: unreadable ({e})")
    m = _FM_RE.match(text)
    if not m:
        raise SkillError(f"{path}: missing YAML frontmatter (--- ... ---)")
    try:
        fm = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as e:
        raise SkillError(f"{path}: invalid frontmatter YAML ({e})")
    if not isinstance(fm, dict):
        raise SkillError(f"{path}: frontmatter must be a mapping")
    return {"frontmatter": fm, "body": m.group(2), "bytes": len(text.encode()),
            "metadata_bytes": len(f"{fm.get('name', '')}: {fm.get('description', '')}".encode()),
            "body_bytes": len(m.group(2).encode())}


def _catalog_ids() -> tuple[set, dict]:
    cat = yaml.safe_load((METH_DIR / "catalog.yaml").read_text()) or {}
    paths = {s["id"]: s.get("path") for s in cat.get("skills", [])}
    return set(paths), paths


def _tree_modes(tree_id: str) -> list:
    p = METH_DIR / "trees" / f"{tree_id.split('.', 1)[-1]}.yaml"
    try:
        return list((yaml.safe_load(p.read_text()) or {}).get("modes") or [])
    except (OSError, yaml.YAMLError):
        return []


def _meth_modes(mid: str, paths: dict) -> list:
    p = METH_DIR / (paths.get(mid) or "") / "SKILL.md"
    try:
        m = _FM_RE.match(p.read_text())
        return list((yaml.safe_load(m.group(1)) or {}).get("modes") or []) if m else []
    except (OSError, yaml.YAMLError, AttributeError):
        return []


def skills_validate(tool_names: Optional[set] = None) -> dict:
    """Check registry <-> native skill files <-> methodology catalog."""
    problems: list[dict] = []
    try:
        reg = load_registry()
    except SkillError as e:
        return {"status": "error", "problems": [{"skill": None, "problem": str(e)}], "skills": {}}
    ids, _paths = _catalog_ids()
    trees = {f"tree.{p.stem}" for p in (METH_DIR / "trees").glob("*.yaml")}
    report = {}
    for name, ent in reg.items():
        p = SKILLS_DIR / name / "SKILL.md"
        try:
            rel = str(p.relative_to(ROOT))
        except ValueError:
            rel = str(p)
        info = {"path": rel, "ok": True}
        if not _NAME_RE.match(name):
            problems.append({"skill": name, "problem": "invalid skill name (lowercase, digits, hyphen; max 64)"})
        ent = ent if isinstance(ent, dict) else {}
        if not ent.get("modes"):
            problems.append({"skill": name, "problem": "no modes declared"})
        for m in ent.get("modes") or []:
            if m not in ("ctf", "bugbounty"):
                problems.append({"skill": name, "problem": f"unknown mode {m!r}"})
        for mid in ent.get("methodology") or []:
            if mid not in ids:
                problems.append({"skill": name, "problem": f"unknown methodology id {mid}"})
        for t in ent.get("trees") or []:
            if t not in trees:
                problems.append({"skill": name, "problem": f"unknown tree {t}"})
        if tool_names is not None:
            for t in ent.get("artifact_tools") or []:
                if t not in tool_names:
                    problems.append({"skill": name, "problem": f"artifact tool {t} is not a registered MCP tool"})
        if not p.exists():
            problems.append({"skill": name, "problem": "registered but SKILL.md missing"})
            info["ok"] = False
            report[name] = info
            continue
        try:
            sk = parse_skill_file(p)
        except SkillError as e:
            problems.append({"skill": name, "problem": str(e)})
            info["ok"] = False
            report[name] = info
            continue
        fm = sk["frontmatter"]
        if fm.get("name") != name:
            problems.append({"skill": name, "problem": f"frontmatter name {fm.get('name')!r} != directory name"})
        desc = fm.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 40:
            problems.append({"skill": name, "problem": "description missing or too short (activation conditions)"})
        elif len(desc) > DESCRIPTION_MAX:
            problems.append({"skill": name, "problem": f"description longer than {DESCRIPTION_MAX} chars"})
        if sk["body_bytes"] > BODY_BUDGET:
            problems.append({"skill": name, "problem": f"body {sk['body_bytes']} B exceeds L2 budget {BODY_BUDGET} B"})
        if f"skill_context('{name}')" not in sk["body"] and f'skill_context("{name}")' not in sk["body"]:
            problems.append({"skill": name, "problem": "body does not start the workflow with skill_context(name)"})
        info.update({"bytes": sk["bytes"], "metadata_bytes": sk["metadata_bytes"], "body_bytes": sk["body_bytes"]})
        report[name] = info
    if SKILLS_DIR.exists():
        for d in SKILLS_DIR.iterdir():
            if d.is_dir() and d.name not in reg:
                problems.append({"skill": d.name, "problem": "SKILL.md directory not in native_skills.yaml registry"})
    return {"status": "ok" if not problems else "problems", "skills": report, "problems": problems}


def skills_list(mode: Optional[str] = None) -> dict:
    reg = load_registry()
    rows = []
    for name, ent in reg.items():
        if mode and mode not in (ent.get("modes") or []):
            continue
        p = SKILLS_DIR / name / "SKILL.md"
        desc = None
        if p.exists():
            try:
                desc = parse_skill_file(p)["frontmatter"].get("description")
            except SkillError:
                desc = None
        rows.append({"name": name, "modes": ent.get("modes"), "summary": ent.get("summary"),
                     "installed": p.exists(), "description": (desc or "")[:160]})
    return {"status": "ok", "skills": rows, "level2": "Claude Code loads a skill's SKILL.md when relevant; "
                                                      "skill_suggest() ranks them for this engagement."}


# ====================================================================== engagement signals


def _signals(slug: Optional[str]) -> tuple[dict, Optional[object]]:
    """{signal: evidence-string} from the engagement stores (read-only)."""
    cfg = get_config()
    sig: dict = {f"mode_{cfg.mode}": f"engagement mode is {cfg.mode}"}
    if not slug:
        sig["no_engagement"] = "no active engagement — start or resume one first"
        if cfg.mode == "bugbounty" and not cfg.scope:
            sig["scope_missing"] = "bug-bounty mode without a scope policy — import a scope file before anything else"
        return sig, None
    import methodology as M
    ctx = M.Context(slug)
    try:
        import engagement as engmod
        sref = engmod.scope_ref()
    except Exception:  # noqa: BLE001
        sref = {}
    if cfg.mode == "bugbounty" and not sref.get("sha256"):
        sig["scope_missing"] = "bug-bounty mode without a scope policy — everything fails closed until scope is set"
    execs = [e for e in ctx.events if e.get("kind") == "execution"]
    if not execs:
        sig["fresh_engagement"] = "no tool has run yet in this engagement"
    else:
        last = execs[-1].get("ended_at") or execs[-1].get("ts") or ""
        try:
            from datetime import datetime
            age = time.time() - datetime.fromisoformat(last).timestamp()
            if age > 1800:
                sig["resume"] = f"last execution {int(age // 60)} min ago — resume from the checkpoint"
        except ValueError:
            pass
    canon = {}
    for s in ctx.services:
        c = s.get("canonical") or s.get("name")
        canon.setdefault(c, []).append(s)
        if s.get("port") == 88:
            canon.setdefault("kerberos", []).append(s)
        if s.get("port") == 53:
            canon.setdefault("dns", []).append(s)
    for c in ("smb", "ftp", "ssh", "smtp", "snmp", "rdp", "ldap", "kerberos", "dns"):
        if canon.get(c):
            s = canon[c][0]
            sig[f"service_{c}"] = f"{c} open on {s['host']}:{s['port']}/{s['proto']}"
    for s in canon.get("smb", []):
        summ = ((s.get("enumerations") or {}).get("smb_enum") or {}).get("last_summary") or {}
        if summ.get("domain") or summ.get("dns_domain"):
            sig["smb_domain"] = f"SMB reports domain {summ.get('dns_domain') or summ.get('domain')}"
    http = ctx.http_targets()
    if http:
        sig["service_http"] = http[0]["evidence"]
    if not ctx.services and not ctx.endpoints and (ctx.session or {}).get("target"):
        sig["no_services"] = f"no services known yet for target {(ctx.session or {}).get('target')}"
    if ctx.endpoints:
        sig["web_endpoints"] = f"{len(ctx.endpoints)} endpoints in the web inventory"
    api = ctx.endpoint_matches("api") + ctx.endpoint_matches("graphql") if "graphql" in M.ENDPOINT_CLASSES \
        else ctx.endpoint_matches("api")
    if api:
        sig["api_endpoints"] = api[0]["evidence"]
    auth = ctx.endpoint_matches("auth")
    if auth:
        sig["auth_endpoints"] = auth[0]["evidence"]
    try:
        import artifact_index as ai
        jt = ai.list_docs(slug, limit=1, type="jwt_analysis")["total"]
        if not jt:
            jt = ai.search('"redacted jwt"', slug, limit=1, snippets=False, log=False)["total"]
        if jt:
            sig["jwt_seen"] = "JWT(s) present in stored artifacts (redacted in the index)"
        issues = ai.integrity_issues(slug, limit=5)
        if issues:
            sig["integrity_issues"] = f"{len(issues)} evidence integrity event(s) ({issues[0]['issue']})"
    except Exception:  # noqa: BLE001
        pass
    live = [f for f in ctx.findings if f.get("verification_status") not in ("false_positive",)
            and f.get("lead_priority") != "dead_end"]
    cand = [f for f in live if f.get("verification_status") in ("candidate", "unverified")]
    if cand:
        sig["candidate_findings"] = f"{len(cand)} candidate finding(s) await verification (e.g. {cand[0]['finding_id']})"
    ver = [f for f in live if f.get("verification_status") == "verified"]
    if ver:
        sig["verified_findings"] = f"{len(ver)} verified finding(s) ready to document"
    noev = [f for f in live if not f.get("evidence_ids")]
    if noev:
        sig["findings_without_evidence"] = f"{len(noev)} finding(s) without evidence (e.g. {noev[0]['finding_id']})"
    try:
        import output_flags as of
        n = of.counts(slug).get("open", 0)
        if n:
            sig["open_output_flags"] = f"{n} output flag(s) need review"
    except Exception:  # noqa: BLE001
        pass
    return sig, ctx


def _slug(engagement: Optional[str]) -> Optional[str]:
    return sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()


def _artifact_reuse(slug: Optional[str], tools: list) -> dict:
    if not slug or not tools:
        return {}
    import artifact_index as ai
    import scan_cache
    out = {}
    try:
        counts = ai.tool_counts(tools, slug)
        cached = {}
        for e in scan_cache.entries(slug):
            cached[e["tool"]] = cached.get(e["tool"], 0) + 1
        for t in tools:
            c = counts.get(t)
            if c or cached.get(t):
                out[t] = {"artifacts": (c or {}).get("count", 0), "latest": (c or {}).get("latest", []),
                          "cached_runs": cached.get(t, 0)}
    except Exception:  # noqa: BLE001
        pass
    return out


def skill_suggest(engagement: Optional[str] = None, limit: int = 4) -> dict:
    """Rank native skills for the CURRENT engagement state. Read-only; it
    lists existing artifacts to reuse before any re-scan is considered."""
    slug = _slug(engagement)
    cfg = get_config()
    reg = load_registry()
    sig, ctx = _signals(slug)
    meth_recs = []
    if ctx is not None:
        try:
            import methodology as M
            meth_recs = M.methodology_next(limit=10, engagement=slug, include_blocked=False,
                                           meter=False).get("recommendations", [])
        except Exception:  # noqa: BLE001
            meth_recs = []
    ranked = []
    for name, ent in reg.items():
        if cfg.mode not in (ent.get("modes") or []):
            continue
        reasons = [{"signal": s, "evidence": sig[s]} for s in ent.get("signals") or [] if s in sig]
        score = sum(_SIGNAL_WEIGHT.get(r["signal"], 10) for r in reasons)
        mine = set(ent.get("methodology") or [])
        for r in meth_recs:
            if r["id"] in mine:
                reasons.append({"signal": "methodology_next", "evidence": f"{r['id']}: {(r.get('why') or [''])[0]}"})
                score += min(40, int(r.get("score") or 0) // 3 + 10)
        if "scope_missing" in sig:
            if name in ("engagement-manager", "bugbounty-recon"):
                reasons.insert(0, {"signal": "scope_missing", "evidence": sig["scope_missing"]})
                score += _SIGNAL_WEIGHT["scope_missing"]
            else:
                continue  # fail closed: nothing else is actionable without scope
        if not reasons:
            continue
        ranked.append({"skill": name, "score": score, "summary": ent.get("summary"), "why": reasons[:4],
                       "reuse_first": _artifact_reuse(slug, ent.get("artifact_tools") or [])})
    ranked.sort(key=lambda r: (-r["score"], _ORDER.index(r["skill"]) if r["skill"] in _ORDER else 99))
    out = {"status": "ok", "engagement": slug, "mode": cfg.mode, "suggestions": ranked[:max(1, int(limit))],
           "more": max(0, len(ranked) - int(limit)), "signals": sorted(sig), "executed": False,
           "next_step": "Load the top skill (Claude Code Skill tool) — its first step is skill_context(<name>). "
                        "Reuse listed artifacts (artifact_search / artifact_read) before re-running any scan."}
    try:
        import metrics
        metrics.record("skill_suggest", slug, item=",".join(r["skill"] for r in ranked[:3]),
                       bytes=len(json.dumps(out, default=str)))
    except Exception:  # noqa: BLE001
        pass
    return out


def _references(mid: str, paths: dict) -> list:
    d = METH_DIR / (paths.get(mid) or "__none__") / "references"
    import upstream_skills
    import adapt_skills
    return ((sorted(p.name for p in d.glob("*.md")) if d.exists() else [])
            + upstream_skills.refs_for_host(mid) + adapt_skills.refs_for_host(mid))


def skill_context(name: str, engagement: Optional[str] = None) -> dict:
    """Level-2 working context for one native skill: mode-filtered methodology
    ids (+ reference names, not content), matching methodology_next steps,
    trees, reusable artifacts, relevant findings. Metered; flags loads that
    the current engagement state does not justify."""
    reg = load_registry()
    if name not in reg:
        raise SkillError(f"unknown native skill {name!r}; known: {', '.join(sorted(reg))}")
    ent = reg[name]
    cfg = get_config()
    slug = _slug(engagement)
    ids, paths = _catalog_ids()
    if cfg.mode not in (ent.get("modes") or []):
        out = {"status": "not_applicable", "skill": name, "mode": cfg.mode,
               "reason": f"{name} is a {'/'.join(ent.get('modes') or [])} skill; current mode is {cfg.mode}",
               "alternatives": [n for n, e in reg.items() if cfg.mode in (e.get("modes") or [])]}
        _meter_ctx(slug, name, out, "wrong_mode")
        return out
    sug = skill_suggest(slug, limit=len(reg))
    sugg = {s["skill"]: s for s in sug["suggestions"]}
    meth = [m for m in ent.get("methodology") or [] if m in ids and cfg.mode in _meth_modes(m, paths)]
    trees = [t for t in ent.get("trees") or [] if cfg.mode in _tree_modes(t)]
    steps = []
    if slug:
        try:
            import methodology as M
            for r in M.methodology_next(limit=25, engagement=slug, include_blocked=False,
                                        meter=False).get("recommendations", []):
                if r["id"] in meth:
                    steps.append({"methodology": r["id"], "why": (r.get("why") or [""])[0][:160],
                                  "suggested_call": (r.get("actions") or [{}])[0].get("suggested_call"),
                                  "existing_artifacts": bool((r.get("actions") or [{}])[0].get("existing_artifacts"))})
        except Exception:  # noqa: BLE001
            pass
    relevant_ids = {st["methodology"] for st in steps}
    if not relevant_ids and meth:  # nothing matched yet: offer the entry method only
        relevant_ids = {meth[0]}
    out = {"status": "ok", "skill": name, "mode": cfg.mode, "engagement": slug,
           "relevant_now": name in sugg, "why": (sugg.get(name) or {}).get("why", []),
           "methodology": [{"id": m, "references": _references(m, paths)} for m in meth if m in relevant_ids],
           "methodology_also_available": [m for m in meth if m not in relevant_ids],
           "trees": trees, "next_steps": steps[:4],
           "reuse_first": (sugg.get(name) or {}).get("reuse_first") or _artifact_reuse(slug, ent.get("artifact_tools") or []),
           "level3": "methodology_show('<id>') for the full method; methodology_show('<id>', "
                     "section='<heading>') or reference='<file>' for a part. Load only what the current step needs.",
           "executed": False}
    if name in ("finding-validation", "reporting", "evidence-management") and slug:
        try:
            import evidence
            want = {"finding-validation": ("candidate", "unverified"), "reporting": ("verified",),
                    "evidence-management": ("candidate", "unverified", "verified")}[name]
            fs = [f for f in evidence.list_findings(engagement=slug) if f["verification_status"] in want
                  and f.get("lead_priority") != "dead_end"]
            out["findings"] = [{"id": f["finding_id"], "title": f["title"][:90], "status": f["verification_status"],
                                "evidence": len(f.get("evidence_ids") or [])} for f in fs[:6]]
        except Exception:  # noqa: BLE001
            pass
    if not out["relevant_now"]:
        out["note"] = ("Not indicated by the current engagement state (no matching signal). "
                       f"Better matches: {', '.join(list(sugg)[:3]) or 'none'}.")
    _meter_ctx(slug, name, out, "suggested" if out["relevant_now"] else "unnecessary")
    return out


def _meter_ctx(slug, name, out, kind):
    try:
        import metrics
        metrics.record("skill_context", slug, item=name, kind=kind, bytes=len(json.dumps(out, default=str)))
    except Exception:  # noqa: BLE001
        pass


# ====================================================================== context budget report


def tool_metadata(tools) -> dict:
    """Bytes of MCP tool metadata as served (description + compact schema)."""
    d = sum(len((getattr(t, "description", None) or "").encode()) for t in tools)
    s = sum(len(json.dumps(getattr(t, "input_schema", None) or {}, separators=(",", ":")).encode()) for t in tools)
    return {"tools": len(tools), "description_bytes": d, "schema_bytes": s, "total_bytes": d + s,
            "names_bytes": sum(len(t.name) + len("mcp__pentest-mcp__") for t in tools)}


def context_report(engagement: Optional[str] = None, tool_meta: Optional[dict] = None) -> dict:
    """Measured context sizes per disclosure level, before/after Step 5, and
    the engagement's actual skill/methodology loading. Bytes are measured;
    tokens are ESTIMATES (~4 bytes/token)."""
    import metrics
    est = metrics.est_tokens
    reg = load_registry()
    native = {}
    for name in reg:
        p = SKILLS_DIR / name / "SKILL.md"
        if p.exists():
            try:
                sk = parse_skill_file(p)
                native[name] = {"metadata_bytes": sk["metadata_bytes"], "body_bytes": sk["body_bytes"]}
            except SkillError:
                native[name] = {"invalid": True}
    meth_bodies = sum(p.stat().st_size for p in METH_DIR.rglob("SKILL.md"))
    meth_refs = sum(p.stat().st_size for p in METH_DIR.rglob("references/*.md"))
    trees = sum(p.stat().st_size for p in (METH_DIR / "trees").glob("*.yaml"))
    claude = CLAUDE_MD.stat().st_size if CLAUDE_MD.exists() else 0
    l1_meta = sum(v.get("metadata_bytes", 0) for v in native.values())
    bodies = [v.get("body_bytes", 0) for v in native.values()]
    base = {}
    try:
        base = json.loads(BASELINE.read_text())
    except (OSError, ValueError):
        pass
    if tool_meta is None:
        try:
            import asyncio
            import server
            tool_meta = tool_metadata(asyncio.run(server.mcp.list_tools()))
        except Exception:  # noqa: BLE001
            tool_meta = {}
    out = {
        "status": "ok",
        "level1_resident": {"claude_md_bytes": claude, "claude_md_budget": CLAUDE_MD_BUDGET,
                            "native_skill_metadata_bytes": l1_meta, "native_skills": len(native),
                            "total_bytes": claude + l1_meta, "estimated_tokens": est(claude + l1_meta)},
        "level2_on_demand": {"per_skill_body_bytes": {k: v.get("body_bytes") for k, v in native.items()},
                             "max_body_bytes": max(bodies) if bodies else 0,
                             "avg_body_bytes": round(sum(bodies) / len(bodies)) if bodies else 0},
        "level3_on_demand": {"methodology_skill_bytes": meth_bodies, "methodology_reference_bytes": meth_refs,
                             "tree_bytes": trees,
                             "if_loaded_all_at_once_estimated_tokens": est(meth_bodies + meth_refs + trees)},
        "mcp_tool_metadata": {"current": tool_meta, "baseline_before_step5": base.get("mcp_tool_metadata"),
                              "deferred_loading": "Claude Code 2.1.x defers MCP tool schemas (ToolSearch): names "
                                                  "are resident, description+schema load per tool on demand."},
        "estimated_tokens_note": metrics.TOKEN_NOTE,
    }
    b = (base.get("mcp_tool_metadata") or {}).get("total_bytes")
    if b and tool_meta.get("total_bytes"):
        out["mcp_tool_metadata"]["reduction_bytes"] = b - tool_meta["total_bytes"]
        out["mcp_tool_metadata"]["reduction_pct"] = round(100 * (b - tool_meta["total_bytes"]) / b, 1)
        out["mcp_tool_metadata"]["estimated_tokens_saved_if_all_loaded"] = est(b - tool_meta["total_bytes"])
    slug = _slug(engagement)
    if slug:
        s = metrics.aggregate(slug)
        sk = s.get("skills") or {}
        out["engagement"] = {"engagement": slug, "skill_contexts": sk.get("loads", 0),
                             "distinct_skills": len(sk.get("distinct", [])),
                             "unnecessary_skill_loads": metrics.skill_load_usage(s)["unnecessary"],
                             "unindicated_at_load": sk.get("unnecessary", 0),
                             "wrong_mode_loads": sk.get("wrong_mode", 0),
                             "skill_suggestions": sk.get("suggests", 0),
                             "methodology_bytes_loaded": s["methodology"]["bytes"],
                             "methodology_loads": s["methodology"]["loads"],
                             "artifact_reads": s["artifacts"]["reads"], "artifact_searches": s["artifacts"]["searches"],
                             "estimated_methodology_tokens_avoided": est(max(0, meth_bodies + meth_refs + trees
                                                                             - s["methodology"]["bytes"]))}
    return out
