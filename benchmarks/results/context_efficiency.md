# Context efficiency — naive vs optimized (deterministic, zero model calls)

> **Published edition.** The raw local validation artifacts cited here are kept out of the repository: real-session transcripts and usage JSON, `/context` snapshots, the engagement integrity reports and the global skill inventory. They contain machine-specific paths and personal environment data. The aggregate figures are reproduced in this document.

_Generated 2026-12-01T12:46:10 by `benchmarks/harness/context_bench.py`; runtime 10.9 s; model calls: **0**._

**Bytes are measured.** Optimized bytes are the serialized MCP tool results, exactly what Claude Code receives. Naive bytes are the on-disk sizes of the files a naive agent would load. **Token figures are estimates (bytes ÷ 4)**; they are not real token counts.

## Summary

| Scenario | Naive | Optimized | Saved | Est. tokens naive → optimized |
|---|---|---|---|---|
| A_ctf_service_recon | 215.1 KB | 48.8 KB | **77.3%** | ~53,771 → ~12,200 |
| B_web_enum_followup | 282.0 KB | 41.9 KB | **85.1%** | ~70,512 → ~10,481 |
| C_cross_session_resume | 367.9 KB | 19.2 KB | **94.8%** | ~91,986 → ~4,812 |

## A_ctf_service_recon

| Naive component | Bytes |  | Optimized component | Bytes |
|---|---|---|---|---|
| all_skills | 20,712 |  | orientation | 2,301 |
| all_methodology | 106,445 |  | skill | 3,334 |
| full_raw_scanner_output | 57,412 |  | methodology | 3,809 |
| repeated_scan_output | 0 |  | tool_response | 27,044 |
| full_execution_history | 30,514 |  | inventory | 3,476 |
|  |  |  | artifact_search | 2,923 |
|  |  |  | artifact_read | 987 |
|  |  |  | record | 1,334 |
|  |  |  | tool_response_repeat | 3,592 |

- **Artifacts:** 28 raw files stored (57.4 KB). Optimized: 1 search, 1 selective read (987 B returned), 0 unnecessary. Naive: 28 full reads, 25 unnecessary (relevant = 3 files containing the question's term).
- **Skills:** loaded ['network-enumeration'] — 3,334 B via MCP vs 20,712 B for all 10 skills.
- **Methodology:** ['ctf.initial-recon.port-scan'] — 3,809 B vs 106,445 B for the whole tree.
- **Tool schemas (reported separately, in neither total):** 17 used = 10,906 B vs all 89 = 41,201 B. Deferred loading only pays for the tools actually used.
- **Reuse:** repeat request served from cache: **True**; duplicate scans avoided 1; cache hit rate 11.1%.

## B_web_enum_followup

| Naive component | Bytes |  | Optimized component | Bytes |
|---|---|---|---|---|
| all_skills | 20,712 |  | orientation | 2,301 |
| all_methodology | 106,445 |  | skill | 2,773 |
| full_raw_scanner_output | 68,999 |  | methodology | 3,951 |
| repeated_scan_output | 68,999 |  | tool_response | 14,151 |
| full_execution_history | 16,894 |  | inventory | 201 |
|  |  |  | artifact_search | 2,998 |
|  |  |  | artifact_read | 984 |
|  |  |  | tool_response_repeat | 13,260 |
|  |  |  | record | 1,304 |

- **Artifacts:** 26 raw files stored (69.0 KB). Optimized: 1 search, 1 selective read (984 B returned), 0 unnecessary. Naive: 26 full reads, 20 unnecessary (relevant = 6 files containing the question's term).
- **Skills:** loaded ['web-enumeration'] — 2,773 B via MCP vs 20,712 B for all 10 skills.
- **Methodology:** ['ctf.web.web-surface-mapping'] — 3,951 B vs 106,445 B for the whole tree.
- **Tool schemas (reported separately, in neither total):** 14 used = 8,669 B vs all 89 = 41,201 B. Deferred loading only pays for the tools actually used.
- **Reuse:** repeat request served from cache: **True**; duplicate scans avoided 3; cache hit rate 50.0%.
  - per tool: `{"web_dir_scan": {"cached": true, "lab_requests": 0}, "sitemap_build": {"cached": true}, "vhost_enum": {"cached": true}, "requests_by_sitemap_and_vhost_repeats": 0}`
  - target-side requests (lab log): `{"first_pass": 194, "followup_including_repeats": 0}`

## C_cross_session_resume

| Naive component | Bytes |  | Optimized component | Bytes |
|---|---|---|---|---|
| replayed_session1_conversation | 282,049 |  | orientation | 7,679 |
| full_execution_history | 16,894 |  | skill | 4,569 |
| repeated_scan_output | 68,999 |  | artifact_search | 1,423 |
|  |  |  | artifact_read | 911 |
|  |  |  | tool_response_repeat | 3,345 |
|  |  |  | record | 1,319 |

- **Artifacts:** 26 raw files stored (69.0 KB). Optimized: 1 search, 1 selective read (911 B returned), 1 unnecessary. Naive: 26 full reads, 25 unnecessary (relevant = 1 files containing the question's term).
- **Skills:** loaded none — 4,569 B via MCP vs 20,712 B for all 10 skills.
- **Methodology:** none — 0 B vs 106,445 B for the whole tree.
- **Tool schemas (reported separately, in neither total):** 8 used = 5,015 B vs all 89 = 41,201 B. Deferred loading only pays for the tools actually used.
- **Reuse:** repeat request served from cache: **True**; duplicate scans avoided 4; cache hit rate 57.1%.
  - target-side requests (lab log): `{"session2_total": 0}`
- **Resume:** fresh-session `engagement_resume` = 7,038 B, versus 41,923 B to replay the optimized session-1 context, or 282,049 B to replay a naive one.

## Integrity and scope

- `bench-ctf`: integrity **ok**, counts `{"evidence_files": 28, "verified": 28, "missing": 0, "modified": 0, "unrecorded": 0, "capsules_valid": 0, "capsules_invalid": 0, "capsules_legacy": 0, "findings": 26}`, issues `{}`
- `bench-web`: integrity **ok**, counts `{"evidence_files": 26, "verified": 26, "missing": 0, "modified": 0, "unrecorded": 0, "capsules_valid": 0, "capsules_invalid": 0, "capsules_legacy": 0, "findings": 10}`, issues `{}`
- Out-of-scope server 127.0.0.2: **0 contacts**.

## Naive model (what is assumed)

- It loads all 10 native skills and the whole `methodology/` tree once per scenario.
- It reads every raw evidence file in full and re-reads the human-readable history (trace.ndjson, journal, state.json, findings). The derived SQLite index in `state/` is excluded.
- In the follow-up (B) and continuation (C) it re-runs the scans instead of reusing them, so the raw output enters context again. In C it also replays the session-1 conversation.
- The naive arm is a model of behaviour, not an observed Claude run. Claude Code's own auto-compaction, or an agent that uses `head`/`grep`, would sit between the two arms.

---

# Step 8 — real interactive validation (Step 7 workflow) and measurement audit

_Added 2026-12-01. The figures below come from four different sources, and they are deliberately kept apart: they count different things and must not be summed or compared as one number._

## A. Byte-based estimates (deterministic harness above)

The scenario tables above are **measured bytes** of MCP results. The naive arm is a *modelled* agent. Token figures in that part are **estimates** (bytes ÷ 4). They are not API counts.

## B. Actual API-reported usage (transcripts, `benchmarks/harness/transcript_usage.py`, 0 model calls)

| | Session 1 (initialize + scan + investigate + record) | Session 2 (fresh-session resume) |
|---|---|---|
| Model requests (main thread) | **18** | **4** |
| Peak context tokens (API-reported) | **83,005** | **62,182** |
| `cache_read_input_tokens` | 1,202,871 | 197,198 |
| `cache_creation_input_tokens` | 60,586 | 37,520 |
| `output_tokens` | 7,966 | 2,613 |
| Subagent usage | none | none |
| pentest-mcp tool calls | 18 | 6 |
| pentest-mcp tool-result bytes (transcript, JSON-escaped content blocks) | 38,296 | 9,493 |

Source files: `real_session_1.json`, `real_session_2.json`.

## C. Context snapshots (`/context`, Claude Code's own estimate)

| Snapshot | Total | Messages | MCP tools (deferred schemas loaded) | Skills listing | System tools |
|---|---|---|---|---|---|
| Session 1 start | 50.9k | 3.5k | 762 | 15.2k | 24.0k |
| Session 1 end | 83.8k | 33.1k | 3.3k | 15.2k | 24.8k |
| Session 2 end | 63.3k | 14.6k | 1.3k | 15.2k | 24.8k |

The `/context` totals are Claude Code's per-category estimates. The peak figures in B are API-reported, so the two differ slightly (83.8k vs 83,005). In both sessions the ~15k-token global skill listing (888 skills) and ~25k of system tools dominate the resident baseline. pentest-mcp's own resident share (server instructions + deferred tool names) is ~1.5k.

## D. Metrics derived from local engagement events (`metrics_summary('val-web-1')`)

| Measure | Value | Note |
|---|---|---|
| MCP responses / bytes | 24 / 48,956 | envelope-serialized, see reconciliation |
| Duplicate scans avoided (cache) | **1** | `web_dir_scan` repeat served from run-000002 |
| HTTP requests sent by the cached repeat | **0** | |
| Fresh-session resume | **ok** | 3,947 B response, 1 call |
| Artifact reads | 4 (3 distinct), 1 full | see audit |
| Methodology loads | 0 | see audit |
| Skill loads | 1: unindicated at load 1, justified by later use 1, unnecessary **0** | Step 8 classifier, see audit |

### Byte reconciliation: 47,789 (transcript) vs 48,956 (metrics)

Both numbers are correct. They use different counting boundaries:

- **Transcript** (`transcript_usage.py`): `json.dumps(content_blocks)` per tool result, i.e. the content list only, with `ensure_ascii=True` escaping.
- **Metrics** (`server._install_response_meter`): `CallToolResult.model_dump_json(exclude_none=True)`, i.e. the whole result envelope `{"content":[…],"is_error":false,"result_type":"complete"}`, with UTF-8 kept unescaped.

The reconciliation is exact: 47,789 + 24 responses × 51 B envelope − 19 non-ASCII characters × 3 B (`—` is 6 B escaped vs 3 B in UTF-8) = **48,956**. The text the model actually received was **41,482 B**, the sum of the content-block texts. Neither the 47,789 nor the 48,956 figure is that text payload.

### Metrics audit

- **`skills.unnecessary: 1` was a misclassification.** `skill_context('web-enumeration')` ran at 11:14:23, before any web activity. The engagement then held only the bare target `127.0.0.1` (no services, no endpoints), so `skill_suggest` had no web signal and the load was tagged `unnecessary`. The very next calls were `http_probe` and `web_dir_scan`, both web-enumeration tools, so the load was useful. Fix (`metrics.skill_load_usage`): the event keeps its point-in-time tag (`unindicated_at_load`). A load counts as `unnecessary` only if none of the skill's registry `artifact_tools` ran afterwards in the engagement. val-web-1 now reports 1 unindicated, 1 justified, 0 unnecessary. A genuinely unused load (e.g. active-directory with no LDAP/SMB activity) still counts (regression test).
- **`artifacts.full_raw_retrievals: 1`**: the session-2 `artifact_read` of `ev-4c1e1f6cb8a20def`, the ffuf `-s` stdout command evidence, **213 B on disk**, 452 B returned with the envelope. "Full" is correct: the whole artifact fit under the read limit, so it was returned in full. It was proportionate (smaller than a grep envelope) and caused no context cost. Classification unchanged.
- **`methodology.loads: 0` is expected.** The validation prompts directed the work (probe, directory scan, investigate stored results). `skill_context` returned the methodology ids (level 2), and the workflow never needed `methodology_show` (level 3). Progressive disclosure is working as designed, not failing.
- **Defect found: `efficiency.skill_loading_overhead_bytes` reported 0** although 676 B of native skill context was loaded. Despite its name, that field has always counted P8 *methodology* bytes. It is kept for compatibility, and `native_skill_context_bytes` now reports the native skill bytes (676 for val-web-1).
