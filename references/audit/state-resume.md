# Reference study: engagement state, summary & resume (Step 2)

_Date: 2026-12-01. Read-only study; nothing copied. Our implementation (`engagement.py`) is independent._

| Repository (license as found) | File | Studied |
|---|---|---|
| autopentest-ai (no license; ideas only) | `server/context_compression.py` | `compress_phase_context`, `get_engagement_summary`, `_summarize_finding` (docstrings and structure) |
| pentest-ai (MIT, `pyproject.toml`) | `engine/working_memory.py` | `WorkingMemory` (engagement boundary), `summary_for_llm` (sampling caps), `CoverageMatrix` (tried/untried pairs) |
| claude-active-directory (MIT, LICENSE missing) | `memory/hunt_journal.py` | append-only JSONL journal with flock, corrupted-line tolerance |

## Concepts adopted
- **Engagement boundary enforced by the state object** (pentest-ai `WorkingMemory`). Our checkpoint records the engagement slug and scope hash and is verified on every read. A checkpoint copied from another engagement is rejected and rebuilt.
- **Compact, structured state rather than raw history** (pentest-ai `summary_for_llm`, autopentest phase summaries). Our checkpoint holds counts, IDs and short one-liners. Full history stays in the P5 trace.
- **Tolerating corrupt lines** (hunt journal). Corrupt checkpoint and state files are quarantined (`corrupt-<ts>.json`) and rebuilt.

## Deliberate differences
- **Byte budget instead of fixed sample caps.** `summary_for_llm` caps item counts (10/30/20), so the size varies with field lengths. We enforce a hard 4 KB limit by trimming the lowest-priority lists first, and we record what was omitted (`omitted: {field: n}`), so nothing is silently lost.
- **Derived, never authoritative.** autopentest stores phase summaries as separate deliverables, which can drift from the real data. Our checkpoint, `progress.json` and `resume.md` are rebuilt deterministically from the trace, findings, inventories and methodology status. Staleness is detected through the trace sequence number.
- **Hypotheses are recoverable.** Each hypothesis change is also a trace op carrying the full hypothesis snapshot, so `hypotheses.json` can be reconstructed from the trace if it is lost or corrupted.
- **No cross-engagement pattern sharing** (pentest-ai `EngagementPattern`). Out of scope here, and it would conflict with engagement isolation.
