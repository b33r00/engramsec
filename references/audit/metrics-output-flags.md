# Study notes — Step 3 metrics & output flags (2026-12-01)

Read-only study. No code copied.

## autopentest-ai `server/tool_verification.py` (NO LICENSE → ideas only)
- What it does: a per-tool validator `_check_<tool>(command, raw)` that returns `(ok, issues, corrections)`.
  - ffuf: an empty result or 0 results means "wordlist or filters wrong".
  - Generic: substring checks for proxy errors, permission denied and timeout.
  - Suggests corrected command lines with extra flags.
- Ideas taken:
  - Output-quality checks are separate from the parser.
  - One generic layer plus tool-specific checks.
  - Empty or degenerate output is a signal in its own right.
- Deliberately different:
  - We never suggest or auto-apply "fixed" commands. Flags are annotations that require review, and they never change execution, scope or findings.
  - We check structure (response-size clustering, identical bodies, all-200 status codes, parse failure, size thresholds), not keyword grepping of raw output.
  - Flags are persisted with a source artifact, a timestamp and `requires_review`. Their reasons never contain raw output.
- Their substring approach ("200" anywhere in the text) is fragile and produces false positives; avoid it.

## pentest-ai (MIT) `engine/probe_budget.py`, `engine/cache.py` (docstrings only)
- Concepts: a per-engagement request budget; cache key = tool + args.
- Already covered by our ratelimit.py and the P6 reuse. Step 4 handles the P7 reuse cache.

## Our design
- `metrics.py`:
  - Append-only `sessions/<slug>/metrics/events.ndjson`, written under flock.
  - Rotated at a size threshold to `events-<n>.ndjson.gz`; aggregates are carried in `rollup.json`, so the summary stays exact after rotation.
  - Bytes are measured; tokens are labelled `estimated_tokens` (bytes/4 heuristic) and are never presented as exact.
- `output_flags.py`:
  - Detectors run inside `trace.finalize_tool` on the structured result.
  - Flags are stored in `sessions/<slug>/metrics/flags.ndjson`; a status update appends a new record.
