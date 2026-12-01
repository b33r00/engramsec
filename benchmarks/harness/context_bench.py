#!/usr/bin/env python3
"""Step 7 — deterministic context-efficiency benchmark (ZERO model calls).

Drives the real pentest-mcp server in-process (server.mcp.call_tool), so every
"optimized" byte is exactly what Claude Code would receive as a tool result.
The "naive" arm is computed from the SAME on-disk data the optimized arm
produced: full skills, full methodology, full raw evidence, full trace/history,
and scans repeated instead of reused.

Targets: only the existing localhost labs (tests/web_lab.py, tests/service_lab.py).
Writes:   benchmarks/results/context_efficiency.json (+ .md via report.py)
Isolation: a temporary PENTEST_MCP sessions dir; the real sessions/ is untouched.

Bytes are measured. Tokens are ESTIMATES (4 bytes/token), labelled as such.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import session as sessionmod  # noqa: E402
from config import load_config, set_config  # noqa: E402

BYTES_PER_TOKEN = 4
OUT = REPO / "benchmarks" / "results" / "context_efficiency.json"
SKILLS_DIR = REPO / ".claude" / "skills"
METH_DIR = REPO / "methodology"


def est_tok(b: int) -> int:
    return round(b / BYTES_PER_TOKEN)


def dir_bytes(p: Path, pattern="*") -> int:
    return sum(f.stat().st_size for f in p.rglob(pattern) if f.is_file())


# --------------------------------------------------------------------- metering


class Ledger:
    """Every MCP call the optimized arm makes, with exact serialized bytes."""

    def __init__(self):
        self.rows: list[dict] = []

    def call(self, server, scenario: str, category: str, tool: str, args: dict):
        r = asyncio.run(server.mcp.call_tool(tool, args))
        b = len(r.model_dump_json(exclude_none=True).encode())
        data = None
        try:
            sc = getattr(r, "structured_content", None) or getattr(r, "structuredContent", None)
            if sc is not None:
                data = sc.get("result", sc) if isinstance(sc, dict) else sc
            else:
                data = json.loads(r.content[0].text)
        except Exception:
            data = None
        self.rows.append({"scenario": scenario, "category": category, "tool": tool, "bytes": b})
        return data, b

    def total(self, scenario: str, category: str | None = None) -> int:
        return sum(r["bytes"] for r in self.rows
                   if r["scenario"] == scenario and (category is None or r["category"] == category))

    def by_category(self, scenario: str) -> dict:
        out: dict = {}
        for r in self.rows:
            if r["scenario"] == scenario:
                out[r["category"]] = out.get(r["category"], 0) + r["bytes"]
        return out

    def calls(self, scenario: str, tool: str | None = None) -> int:
        return sum(1 for r in self.rows if r["scenario"] == scenario and (tool is None or r["tool"] == tool))


def raw_evidence_bytes(eng_dir: Path) -> dict:
    """Per-artifact raw bytes on disk (what a naive agent would cat into context)."""
    out = {}
    raw = eng_dir / "raw"
    if raw.exists():
        for f in raw.rglob("*"):
            if f.is_file() and "tampered" not in f.parts:
                out[str(f.relative_to(eng_dir))] = f.stat().st_size
    return out


def history_bytes(eng_dir: Path) -> int:
    """Execution history a naive agent would re-read: trace + journal + state."""
    total = 0
    # human-readable history only; state/ (derived SQLite index) is excluded on purpose
    for name in ("trace.ndjson", "journal.ndjson", "state.json", "findings", "notes"):
        p = eng_dir / name
        if p.is_file():
            total += p.stat().st_size
        elif p.is_dir():
            total += dir_bytes(p)
    return total


def skill_bytes() -> dict:
    per = {d.name: dir_bytes(d) for d in sorted(SKILLS_DIR.iterdir()) if d.is_dir()}
    return {"per_skill": per, "all": sum(per.values())}


def schema_bytes(server) -> dict:
    ts = asyncio.run(server.mcp.list_tools())
    per = {t.name: len(json.dumps({"name": t.name, "description": t.description,
                                   "input_schema": t.input_schema}).encode()) for t in ts}
    return {"per_tool": per, "all": sum(per.values()), "count": len(per)}


def files_containing(eng_dir: Path, terms: list[str]) -> set[str]:
    hit = set()
    for rel in raw_evidence_bytes(eng_dir):
        try:
            txt = (eng_dir / rel).read_text(errors="replace").lower()
        except Exception:
            continue
        if any(t.lower() in txt for t in terms):
            hit.add(rel)
    return hit


def ids_from_search(res) -> list[str]:
    if not isinstance(res, dict):
        return []
    rows = res.get("results") or res.get("artifacts") or res.get("hits") or []
    ids = []
    for r in rows:
        if isinstance(r, dict):
            i = r.get("id") or r.get("artifact_id") or r.get("evidence_id")
            if i:
                ids.append(i)
    return ids


# --------------------------------------------------------------------- scenarios


def scenario_ctf(server, L: Ledger, slab, tmp: Path) -> dict:
    """A — CTF service recon on the P7 service lab."""
    S = "A_ctf_service_recon"
    H = "127.0.0.1"
    L.call(server, S, "orientation", "session_start", {"engagement": "bench-ctf", "target": H})
    L.call(server, S, "orientation", "engagement_resume", {})
    sug, _ = L.call(server, S, "skill", "skill_suggest", {})
    ctx, _ = L.call(server, S, "skill", "skill_context", {"name": "network-enumeration"})
    meth_ids = [m["id"] for m in (ctx or {}).get("methodology", [])][:1] or ["ctf.network.smb-enumeration"]
    loaded_skills = ["network-enumeration"]
    for mid in meth_ids:
        L.call(server, S, "methodology", "methodology_show", {"item_id": mid})
    P = slab.ports
    enum_calls = [
        ("smb_enum", {"host": H, "port": P.get("smb")}),
        ("ssh_enum", {"host": H, "port": P.get("ssh")}),
        ("snmp_enum", {"host": H, "port": P.get("snmp"), "community": "labro"}),
        ("ftp_enum", {"host": H, "port": P.get("ftp")}),
        ("smtp_enum", {"host": H, "port": P.get("smtp")}),
        ("ldap_enum", {"host": H, "port": P.get("ldap")}),
        ("rdp_enum", {"host": H, "port": P.get("rdp_legacy"), "use_nmap": False}),
        ("rdp_enum", {"host": H, "port": P.get("rdp_nla"), "use_nmap": False}),
    ]
    services_run = []
    for tool, args in enum_calls:
        svc = tool.split("_")[0]
        if args.get("port") and slab.available.get(svc if svc != "rdp" else "rdp_nla", True):
            L.call(server, S, "tool_response", tool, args)
            services_run.append(tool)
    L.call(server, S, "inventory", "service_inventory", {"action": "list"})
    # Follow-up question: "which services allow anonymous access?" — search, then read selectively.
    q, _ = L.call(server, S, "artifact_search", "artifact_search", {"query": "anonymous", "limit": 5})
    ids = ids_from_search(q)
    reads = []
    for aid in ids[:2]:
        r, b = L.call(server, S, "artifact_read", "artifact_read", {"artifact_id": aid, "grep": "anonymous"})
        reads.append(aid)
    L.call(server, S, "record", "finding_add", {"title": "Anonymous FTP access", "target": f"{H}:{P.get('ftp')}",
                                                "severity": "medium", "evidence_ids": ids[:1]})
    L.call(server, S, "record", "checkpoint_create", {"reason": "completion"})
    # Re-asking for SMB must not rescan: cached (max_age default).
    before = len(getattr(slab, "log", {}).get("smb", [])) if isinstance(getattr(slab, "log", None), dict) else None
    again, _ = L.call(server, S, "tool_response_repeat", "smb_enum", {"host": H, "port": P.get("smb")})
    eng_dir = sessionmod.SESSIONS_DIR / "bench-ctf"
    return {"scenario": S, "eng_dir": eng_dir, "loaded_skills": loaded_skills, "methodology_ids": meth_ids,
            "services_run": services_run, "search_ids": ids, "reads": reads, "relevant_terms": ["anonymous"],
            "repeat_cached": bool(isinstance(again, dict) and (again.get("cached") or again.get("reused"))),
            "lab_requests": None}


def scenario_web(server, L: Ledger, wlab, tmp: Path) -> dict:
    """B — web enumeration + follow-up on the P6 web lab."""
    S = "B_web_enum_followup"
    base = wlab.base
    wordlist = str(REPO / "wordlists" / "web-small.txt")
    L.call(server, S, "orientation", "session_start", {"engagement": "bench-web", "target": "127.0.0.1"})
    L.call(server, S, "orientation", "engagement_resume", {})
    L.call(server, S, "skill", "skill_suggest", {})
    ctx, _ = L.call(server, S, "skill", "skill_context", {"name": "web-enumeration"})
    meth_ids = [m["id"] for m in (ctx or {}).get("methodology", [])][:1]
    for mid in meth_ids:
        L.call(server, S, "methodology", "methodology_show", {"item_id": mid})
    wlab.clear()
    L.call(server, S, "tool_response", "http_probe", {"target": base})
    L.call(server, S, "tool_response", "sitemap_build", {"url": base, "use_katana": "never"})
    L.call(server, S, "tool_response", "web_dir_scan", {"url": base, "wordlist": wordlist,
                                                        "extensions": "zip,bak", "tool": "ffuf"})
    L.call(server, S, "tool_response", "vhost_enum", {"url": base, "domain": "lab.test"})
    first_requests = len(wlab.log)
    # Follow-up: "which discovered paths expose sensitive files?" — reuse, don't rescan.
    wlab.clear()
    L.call(server, S, "inventory", "endpoint_inventory", {"action": "query", "path_contains": "bak"})
    q, _ = L.call(server, S, "artifact_search", "artifact_search", {"query": "backup", "limit": 5})
    ids = ids_from_search(q)
    reads = []
    for aid in ids[:2]:
        L.call(server, S, "artifact_read", "artifact_read", {"artifact_id": aid, "grep": "backup"})
        reads.append(aid)
    again, _ = L.call(server, S, "tool_response_repeat", "web_dir_scan",
                      {"url": base, "wordlist": wordlist, "extensions": "zip,bak", "tool": "ffuf"})
    n = len(wlab.log)
    again_sm, _ = L.call(server, S, "tool_response_repeat", "sitemap_build", {"url": base, "use_katana": "never"})
    again_vh, _ = L.call(server, S, "tool_response_repeat", "vhost_enum", {"url": base, "domain": "lab.test"})
    repeat_detail = {"web_dir_scan": {"cached": bool(isinstance(again, dict) and again.get("cached")),
                                      "lab_requests": n},
                     "sitemap_build": {"cached": bool(isinstance(again_sm, dict) and again_sm.get("cached"))},
                     "vhost_enum": {"cached": bool(isinstance(again_vh, dict) and again_vh.get("cached"))},
                     "requests_by_sitemap_and_vhost_repeats": len(wlab.log) - n}
    followup_requests = len(wlab.log)
    L.call(server, S, "record", "finding_add", {"title": "Backup archive exposed (/backup.zip)",
                                                "target": base + "/backup.zip", "severity": "medium",
                                                "evidence_ids": ids[:1]})
    L.call(server, S, "record", "checkpoint_create", {"reason": "completion"})
    eng_dir = sessionmod.SESSIONS_DIR / "bench-web"
    return {"scenario": S, "eng_dir": eng_dir, "loaded_skills": ["web-enumeration"], "methodology_ids": meth_ids,
            "search_ids": ids, "reads": reads, "relevant_terms": ["backup"],
            "repeat_cached": bool(isinstance(again, dict) and again.get("cached")), "repeat_detail": repeat_detail,
            "lab_requests": {"first_pass": first_requests, "followup_including_repeats": followup_requests}}


def scenario_resume(server, L: Ledger, wlab, prior: dict) -> dict:
    """C — fresh-session continuation of B (new process == cleared pin, no conversation)."""
    S = "C_cross_session_resume"
    base = wlab.base
    wordlist = str(REPO / "wordlists" / "web-small.txt")
    session1_context = L.total(prior["scenario"])  # everything session 1 put into Claude's context
    sessionmod.clear_pin()
    wlab.clear()
    res, resume_b = L.call(server, S, "orientation", "engagement_resume", {"engagement": "bench-web"})
    L.call(server, S, "orientation", "session_start", {"engagement": "bench-web", "target": "127.0.0.1"})
    L.call(server, S, "skill", "skill_suggest", {})
    q, _ = L.call(server, S, "artifact_search", "artifact_search", {"query": "config", "limit": 5})
    ids = ids_from_search(q)
    for aid in ids[:1]:
        L.call(server, S, "artifact_read", "artifact_read", {"artifact_id": aid, "grep": "config"})
    again, _ = L.call(server, S, "tool_response_repeat", "web_dir_scan",
                      {"url": base, "wordlist": wordlist, "extensions": "zip,bak", "tool": "ffuf"})
    L.call(server, S, "record", "finding_add", {"title": "Config backup exposed (/config.php.bak)",
                                                "target": base + "/config.php.bak", "severity": "medium",
                                                "evidence_ids": ids[:1]})
    L.call(server, S, "record", "checkpoint_create", {"reason": "completion"})
    return {"scenario": S, "eng_dir": prior["eng_dir"], "loaded_skills": [], "methodology_ids": [],
            "search_ids": ids, "reads": ids[:1], "relevant_terms": ["config"],
            "repeat_cached": bool(isinstance(again, dict) and again.get("cached")),
            "session1_context_bytes": session1_context, "resume_bytes": resume_b,
            "lab_requests": {"session2_total": len(wlab.log)}}


# --------------------------------------------------------------------- naive model


def naive_cost(sc: dict, L: Ledger, skills: dict, meth_all: int, schemas: dict, resume_of: dict | None) -> dict:
    """What a naive agent would put in context for the same investigation (measured bytes)."""
    eng = sc["eng_dir"]
    raw = raw_evidence_bytes(eng)
    raw_total = sum(raw.values())
    hist = history_bytes(eng)
    tool_resp = L.total(sc["scenario"], "tool_response")
    parts = {
        "all_skills": skills["all"],
        "all_methodology": meth_all,
        "full_raw_scanner_output": raw_total,
        # follow-up re-runs the scans instead of reusing them: raw output enters context again
        "repeated_scan_output": raw_total if sc["scenario"] != "A_ctf_service_recon" else 0,
        "full_execution_history": hist,
    }
    if resume_of is not None:
        # Continuing without a checkpoint = replaying session 1's conversation context.
        parts = {
            # naive continuation: re-read the naive session-1 conversation, the history, and rescan
            "replayed_session1_conversation": resume_of["naive_total_bytes"],
            "full_execution_history": hist,
            "repeated_scan_output": raw_total,
        }
    total = sum(parts.values())
    return {"parts": parts, "naive_total_bytes": total, "naive_estimated_tokens": est_tok(total),
            "artifacts_read_full": len(raw), "raw_files": raw}


def optimized_cost(sc: dict, L: Ledger, schemas: dict, used_tools: set[str]) -> dict:
    cats = L.by_category(sc["scenario"])
    total = sum(cats.values())  # tool schemas reported separately (not in either total)
    return {"parts": cats, "optimized_total_bytes": total, "optimized_estimated_tokens": est_tok(total)}


# --------------------------------------------------------------------- main


def main() -> int:
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="ctxbench-"))
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    sessionmod.SESSIONS_DIR = tmp / "sessions"
    sessionmod.SESSIONS_DIR.mkdir()
    sessionmod.CURRENT_POINTER = sessionmod.SESSIONS_DIR / "_current.json"
    sessionmod.clear_pin()
    set_config(load_config(mode="ctf", output_dir=str(tmp / "out")))

    from tests import web_lab
    from tests.service_lab import Lab
    import metrics
    import server

    wlab = web_lab.start()
    slab = Lab().start()
    results = {"generated": dt.datetime.now().isoformat(timespec="seconds"), "model_calls": 0,
               "bytes_per_token_estimate": BYTES_PER_TOKEN,
               "token_note": "All *_estimated_tokens are ESTIMATES (bytes/4). Bytes are measured.",
               "labs": {"web": wlab.base, "service_ports": slab.ports, "service_available": slab.available},
               "scenarios": []}
    try:
        skills = skill_bytes()
        meth_all = dir_bytes(METH_DIR)
        schemas = schema_bytes(server)
        L = Ledger()
        scs = []
        a = scenario_ctf(server, L, slab, tmp)
        a_metrics = metrics.metrics_summary("bench-ctf")
        scs.append((a, a_metrics))
        b = scenario_web(server, L, wlab, tmp)
        b_metrics = metrics.metrics_summary("bench-web")
        scs.append((b, b_metrics))
        c = scenario_resume(server, L, wlab, b)
        c_metrics = metrics.metrics_summary("bench-web")
        scs.append((c, c_metrics))
        integrity = {}
        for eng in ("bench-ctf", "bench-web"):
            v, _ = L.call(server, "_verify", "verify", "evidence_verify", {"engagement": eng, "full": True})
            v = v if isinstance(v, dict) else {}
            integrity[eng] = {"integrity": v.get("integrity"), "counts": v.get("counts"),
                              "issues_by_type": v.get("issues_by_type"),
                              "issue_paths": [i.get("path") for i in (v.get("issues_sample") or [])]}
        prev_naive = None
        for sc, m in scs:
            used_tools = {r["tool"] for r in L.rows if r["scenario"] == sc["scenario"]}
            naive = naive_cost(sc, L, skills, meth_all, schemas,
                               prev_naive if sc["scenario"].startswith("C_") else None)
            if sc["scenario"].startswith("B_"):
                prev_naive = naive
            opt = optimized_cost(sc, L, schemas, used_tools)
            relevant = files_containing(sc["eng_dir"], sc["relevant_terms"])
            row = {
                "scenario": sc["scenario"],
                "naive": {k: v for k, v in naive.items() if k != "raw_files"},
                "optimized": opt,
                "savings": {
                    "bytes": naive["naive_total_bytes"] - opt["optimized_total_bytes"],
                    "pct": round(100 * (1 - opt["optimized_total_bytes"] / max(1, naive["naive_total_bytes"])), 1),
                    "estimated_tokens_saved": est_tok(naive["naive_total_bytes"] - opt["optimized_total_bytes"]),
                },
                "artifacts": {
                    "stored_raw_files": len(naive["raw_files"]),
                    "stored_raw_bytes": sum(naive["raw_files"].values()),
                    "searched_calls": L.calls(sc["scenario"], "artifact_search"),
                    "search_hits": len(sc["search_ids"]),
                    "read_calls_optimized": len(sc["reads"]),
                    "optimized_unnecessary_reads": sum(1 for i in sc["reads"] if f"raw/{i}.json" not in relevant),
                    "relevant_raw_files": len(relevant),
                    "naive_reads": len(naive["raw_files"]),
                    "naive_unnecessary_reads": len(naive["raw_files"]) - len(relevant),
                    "bytes_returned_by_artifact_reads": L.total(sc["scenario"], "artifact_read"),
                },
                "skills": {"loaded": sc["loaded_skills"], "loaded_bytes_via_mcp": L.total(sc["scenario"], "skill"),
                           "all_skills_bytes": skills["all"], "skills_available": len(skills["per_skill"])},
                "methodology": {"ids_loaded": sc["methodology_ids"],
                                "loaded_bytes": L.total(sc["scenario"], "methodology"),
                                "all_methodology_bytes": meth_all},
                "tool_schemas": {"used": sorted(used_tools),
                                 "used_bytes": sum(schemas["per_tool"].get(t, 0) for t in used_tools),
                                 "all_bytes": schemas["all"], "all_count": schemas["count"]},
                "reuse": {"repeat_request_served_from_cache": sc["repeat_cached"],
                          "repeat_detail": sc.get("repeat_detail"),
                          "lab_requests": sc.get("lab_requests"),
                          "duplicate_scans_avoided": (m.get("efficiency") or {}).get("duplicate_scans_avoided"),
                          "scan_cache_hit_rate_pct": (m.get("efficiency") or {}).get("scan_cache_hit_rate_pct")},
                "step3_metrics": {k: m.get(k) for k in ("measured_bytes", "estimated_tokens", "efficiency",
                                                       "checkpoint", "resume", "artifacts")},
            }
            if sc["scenario"].startswith("C_"):
                row["resume"] = {"resume_response_bytes": sc["resume_bytes"],
                                 "session1_context_bytes": sc["session1_context_bytes"],
                                 "note": "MCP-without-checkpoint alternative = replaying session1_context_bytes; "
                                         "checkpoint resume returns resume_response_bytes instead"}
            results["scenarios"].append(row)
        results["integrity"] = integrity
        lg = getattr(slab, "log", {}) or {}
        results["scope"] = {"out_of_scope_ftp_127.0.0.2_contacts": len(lg.get("ftp_offscope", [])),
                            "out_of_scope_available": slab.available.get("ftp_offscope")}
        results["engagement_dir_bytes"] = {
            eng: {c.name: (dir_bytes(c) if c.is_dir() else c.stat().st_size)
                  for c in sorted((sessionmod.SESSIONS_DIR / eng).iterdir())}
            for eng in ("bench-ctf", "bench-web")}
        results["calls"] = L.rows
        results["runtime_s"] = round(time.time() - t0, 1)
    finally:
        try:
            slab.stop()
        except Exception:
            pass
        web_lab.stop()
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        sessionmod.clear_pin()
        shutil.rmtree(tmp, ignore_errors=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2, default=str))
    print(f"wrote {OUT} in {results.get('runtime_s')}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
