#!/usr/bin/env python3
"""Render benchmarks/results/context_efficiency.md from context_efficiency.json (no model calls)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "benchmarks" / "results" / "context_efficiency.json"
DST = REPO / "benchmarks" / "results" / "context_efficiency.md"


def kb(b) -> str:
    return f"{b / 1000:,.1f} KB"


def tok(b) -> str:
    return f"~{round(b / 4):,}"


def main() -> int:
    d = json.loads(SRC.read_text())
    L = []
    w = L.append
    w("# Context efficiency — naive vs optimized (deterministic, zero model calls)\n")
    w(f"_Generated {d['generated']} by `benchmarks/harness/context_bench.py`; runtime {d['runtime_s']} s; "
      f"model calls: **{d['model_calls']}**._\n")
    w("**Bytes are measured.** Optimized bytes are the serialized MCP tool results, exactly what Claude Code "
      "receives. Naive bytes are the on-disk sizes of the files a naive agent would load. "
      "**Token figures are estimates (bytes ÷ 4)**; they are not real token counts.\n")
    w("## Summary\n")
    w("| Scenario | Naive | Optimized | Saved | Est. tokens naive → optimized |")
    w("|---|---|---|---|---|")
    for s in d["scenarios"]:
        n, o = s["naive"]["naive_total_bytes"], s["optimized"]["optimized_total_bytes"]
        w(f"| {s['scenario']} | {kb(n)} | {kb(o)} | **{s['savings']['pct']}%** | {tok(n)} → {tok(o)} |")
    w("")
    for s in d["scenarios"]:
        w(f"## {s['scenario']}\n")
        w("| Naive component | Bytes |  | Optimized component | Bytes |")
        w("|---|---|---|---|---|")
        np_ = list(s["naive"]["parts"].items())
        op = list(s["optimized"]["parts"].items())
        for i in range(max(len(np_), len(op))):
            a = np_[i] if i < len(np_) else ("", "")
            b = op[i] if i < len(op) else ("", "")
            w(f"| {a[0]} | {a[1] if a[1] == '' else f'{a[1]:,}'} |  | {b[0]} | {b[1] if b[1] == '' else f'{b[1]:,}'} |")
        a = s["artifacts"]
        w("")
        w(f"- **Artifacts:** {a['stored_raw_files']} raw files stored ({kb(a['stored_raw_bytes'])}). "
          f"Optimized: {a['searched_calls']} search, {a['read_calls_optimized']} selective read "
          f"({a['bytes_returned_by_artifact_reads']:,} B returned), {a['optimized_unnecessary_reads']} unnecessary. "
          f"Naive: {a['naive_reads']} full reads, {a['naive_unnecessary_reads']} unnecessary "
          f"(relevant = {a['relevant_raw_files']} files containing the question's term).")
        sk, me = s["skills"], s["methodology"]
        w(f"- **Skills:** loaded {sk['loaded'] or 'none'} — {sk['loaded_bytes_via_mcp']:,} B via MCP "
          f"vs {sk['all_skills_bytes']:,} B for all {sk['skills_available']} skills.")
        w(f"- **Methodology:** {me['ids_loaded'] or 'none'} — {me['loaded_bytes']:,} B vs "
          f"{me['all_methodology_bytes']:,} B for the whole tree.")
        ts = s["tool_schemas"]
        w(f"- **Tool schemas (reported separately, in neither total):** {len(ts['used'])} used = "
          f"{ts['used_bytes']:,} B vs all {ts['all_count']} = {ts['all_bytes']:,} B. Deferred loading only pays "
          f"for the tools actually used.")
        r = s["reuse"]
        w(f"- **Reuse:** repeat request served from cache: **{r['repeat_request_served_from_cache']}**; "
          f"duplicate scans avoided {r['duplicate_scans_avoided']}; cache hit rate {r['scan_cache_hit_rate_pct']}%.")
        if r.get("repeat_detail"):
            w(f"  - per tool: `{json.dumps(r['repeat_detail'])}`")
        if r.get("lab_requests"):
            w(f"  - target-side requests (lab log): `{json.dumps(r['lab_requests'])}`")
        if s.get("resume"):
            rs = s["resume"]
            w(f"- **Resume:** fresh-session `engagement_resume` = {rs['resume_response_bytes']:,} B, versus "
              f"{rs['session1_context_bytes']:,} B to replay the optimized session-1 context, or "
              f"{s['naive']['parts'].get('replayed_session1_conversation', 0):,} B to replay a naive one.")
        w("")
    w("## Integrity and scope\n")
    for eng, v in d["integrity"].items():
        w(f"- `{eng}`: integrity **{v['integrity']}**, counts `{json.dumps(v['counts'])}`, issues "
          f"`{json.dumps(v['issues_by_type'])}`")
    w(f"- Out-of-scope server 127.0.0.2: **{d['scope']['out_of_scope_ftp_127.0.0.2_contacts']} contacts**.")
    w("")
    w("## Naive model (what is assumed)\n")
    w("- It loads all 10 native skills and the whole `methodology/` tree once per scenario.")
    w("- It reads every raw evidence file in full and re-reads the human-readable history "
      "(trace.ndjson, journal, state.json, findings). The derived SQLite index in `state/` is excluded.")
    w("- In the follow-up (B) and continuation (C) it re-runs the scans instead of reusing them, so the raw "
      "output enters context again. In C it also replays the session-1 conversation.")
    w("- The naive arm is a model of behaviour, not an observed Claude run. Claude Code's own auto-compaction, "
      "or an agent that uses `head`/`grep`, would sit between the two arms.")
    DST.write_text("\n".join(L) + "\n")
    print(f"wrote {DST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
