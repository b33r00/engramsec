# EngramSec — Project Status

_Release: **EngramSec v1.0.1** (2026-12-01, security hotfix; prepared, not yet tagged). Internal identifiers (`pentest-mcp` MCP server id, module and tool names) are unchanged for compatibility. See `CHANGELOG.md`, `SECURITY.md`, `references/SSH_INTEGRATION.md`._

## v1.0.1 — External validation security hotfix

### External validation (first external run, a HackMyVM lab, v1.0.0)
- A single authorized host was enumerated on one TCP port: SSH service discovery, then
  an authenticated read-only enumeration through the local shell plus `sshpass -f`
  (password kept in a 0600 scratch file). Target-specific details stay in the local
  engagement store and are deliberately excluded from this document.
- Evidence verified end to end; the checkpoint resumed in a fresh session.
- Gaps found:
  1. **P0** CTF `scope_check` allowed any host or port, including the neighbouring IP.
  2. **P0** the sanitizer did not redact a bare password or `sshpass -p`.
  3. No authenticated SSH tool existed.
  4. Duplicate IP/hostname service records.
  5. Methodology stayed `not_started`.
  6. False `SCOPE CHANGED` on resume.
  7. Port false positives in redaction; multiline `wait_for`; the shell pane offset.

### Fixed / delivered
- **P0 scope:** CTF is enforced and fails closed:
  - exact hosts; `host:port` means TCP; explicit protocols;
  - exclusions win;
  - an explicit list is the whole scope, and resume never broadens it;
  - hostname resolution is recorded at start and only restricts;
  - every execution boundary re-checks at real ports and protocols;
  - strict IPv4 literal detection (OIDs are not IPs).
- **P0 secrets:** `redaction.py` provides an ephemeral registry plus patterns. Redaction
  applies before every persistent write (trace, raw evidence, findings, journal/state,
  checkpoint, activity log) and on MCP responses and exceptions. Ports are preserved.
  The local shell is opt-in.
- **P1:**
  - `ssh_authenticated_enum`: read-only catalog, strict host key, askpass;
  - canonical services with aliases and a read-only duplicates report;
  - derived methodology state (`partially_completed`, completion needs every action);
  - resume hash identity (entry list, v1.0.0 hash recognised, established vs. changed
    vs. missing).
- **P2:** shell pane offset (blank rows, `clear`); multiline `wait_for` that matches
  only new output.

### Verified
- **Full regression:** `.venv/bin/python tests/run_all.py` gives **1522 passed, 0 failed,
  6 skipped**, and the real `sessions/` is untouched.
  - The 6 skips are unchanged: 5 scanners not installed, 1 opt-in live Claude check.
  - The v1.0.0 baseline was 1334/0/6.
- **New suite:** `tests/test_v101_hotfix.py` has **178** checks:
  - the scope matrix reproducing the validation scenario with injected DNS;
  - redaction patterns, false positives and the end-to-end secret lifecycle;
  - the MCP boundary and resume hashes;
  - canonical services and methodology states;
  - a real tmux shell;
  - a **real isolated local sshd** (key auth; zero-traffic denial checked against the
    sshd log);
  - the password path with a mocked transport.
- **Existing suites** now authorize their localhost labs explicitly. No policy was
  weakened. Some assertions were updated to the enforced semantics:
  - `unscoped` → `out_of_scope`;
  - discovered vhosts are not promoted;
  - an explicit scope must cover the target;
  - derived methodology progress;
  - 86 default tools.
- **Existing engagement evidence:** the external-validation engagement was re-verified
  with the v1.0.1 code at its real paths: evidence intact, resume match with no false
  scope warning, and the engagement store is byte-identical before and after (verified
  through a read-only bind-mounted copy in a private namespace; the store is never
  written by verification).
  - A plain copy reports a false "blob path outside" issue under **both** v1.0.0 and
    v1.0.1: the blob record stores an absolute path. That is a pre-existing limitation,
    not a regression.

### Limitations
- A bare, never-registered password in free text cannot be detected. Use
  `secret_register` or credential parameters.
- SSH password authentication was verified with a mocked transport only. An
  unprivileged sshd cannot check passwords; key authentication ran end-to-end. There
  has been no new external run (by instruction).
- Windows host enumeration still references the opt-in local shell. No WinRM adapter.
- Evidence blob records store absolute paths, so a copied or moved engagement fails the
  blob-path check.
- Pre-v1.0.1 duplicate service records are reported, never merged. An engagement with
  no recorded hostname→IP association keeps its separate hostname and IP records.

## Phase summary

| Phase | Scope | Status | Verification |
|---|---|---|---|
| P1–P3 | core MCP, recon (nmap), session store, DNS / subdomain enumeration | done | `test_local_first.py` (22), `test_phase3_dns.py` (42), `test_regression_tools.py` (19) |
| P4 | evidence & findings (immutable evidence, candidate/verified, capsules) | done | `test_p4_evidence.py` (21) |
| P5 | execution trace, replay, resume | done | `test_p5_trace.py` (22), `test_p5_replay.py` (17) |
| P6 | web enumeration & attack-surface discovery (8 tools) | done | `test_p6_web.py` (154) |
| P6 close-out | screenshot scope proxy, shared rate budget, binary audit, artifact retrieval, context compaction | done | `test_p6_closeout.py` (77 pass, 5 skip) |
| P7 | network & service enumeration (7 enumerators + service_inventory + cve_enrich) | done | `test_p7_services.py` (136) |
| Audit | reference-repository audit (11 repos) | done | `references/REFERENCE_AUDIT.md`, `THIRD_PARTY_PROVENANCE.md` |
| P8 | methodology & skill engine (25 skills, 9 decision trees, 5 tools) | done | `test_p8_methodology.py` (93) |
| Arch 1 | bug-bounty scope files + centralized scope policy | done | `test_scope.py` (175) |
| Arch 2 | engagement state: summary, resume, checkpoint, hypotheses | done | `test_engagement_state.py` (80) |
| Arch 3 | usage metrics, token-efficiency analysis, output flags | done | `test_metrics.py` (67) |
| Arch 4 | SQLite FTS5 artifact index, relations, integrity-checked reads, shared scan reuse cache | done | `test_artifact_index.py` (116) |
| Arch 5 | native Claude Code skills, progressive disclosure, MCP metadata reduction, optional HTB group | done | `test_native_skills.py` (122 + 1 opt-in live check) |
| Arch 6 | evidence integrity: SHA-256 hash chain, capsule integrity, anchors, tamper detection | done | `test_evidence_integrity.py` (89) |
| Step 7 | zero-model context-efficiency benchmark; evidence payload/metadata collision fix; global skill audit | done (real 2-session validation run) | `test_evidence_field_collisions.py` (22); `benchmarks/` |
| Step 8 | stabilization from the real validation: CTF effective scope, wordlist comments, stable finding identity, outcome-based skill metrics, test isolation | done | `test_step8_stabilization.py` (57) |

**Full regression suite (`.venv/bin/python tests/run_all.py`), 2026-12-01 (after Step 8):
1334 passed, 0 failed, 6 skipped; real `sessions/` untouched** (previously 1255) (5 = feroxbuster/dirsearch/katana/gowitness/gau real runs — binaries not installed, gau needs public archives; 1 = live Claude Code skill-discovery check, opt-in via `PENTEST_MCP_TEST_CLAUDE=1` because it makes a model call — run once manually: passed).
tools that are not installed on this machine (feroxbuster, dirsearch, katana,
gowitness, gau — see the P6 close-out section). P7 has no skips.

## Step 8 — Stabilization from the real interactive validation

Details: `benchmarks/reports/PILOT_REPORT.md` §7, `benchmarks/results/context_efficiency.md` § Step 8.

### Real validation results (Step 7 workflow, `val-web-1`)
- **Session 1:** 18 model requests, peak context 83,005 tokens. **Session 2:** 4 requests, 62,182 (API-reported).
- 1 duplicate scan avoided through the cache, and 0 new HTTP requests on the cached repeat. The fresh-session resume succeeded.
- Full integrity verification: 7/7 evidence files, 23 chain events, 0 issues.

### Fixed
- **CTF scope attribution** (`scope.py`, `config.py`).
  - The effective scope set by `session_start` (the supplied target, /32 or /128) is now read from the engagement's `state.json` in any process, CTF only.
  - Matching targets are labelled `in_scope`; other CTF targets stay operator-trusted `unscoped`.
  - Effect: no false "SCOPE CHANGED" on a fresh resume or an auto-checkpoint from another process.
  - Bug bounty never falls back to stored state (still fail-closed).
- **Wordlists** (`tools/web.py`).
  - Comments and blank lines (including indented `#`) are stripped before any engine sees the list, and ffuf also gets `-ic`.
  - `MVvocxXa` reproduced: it is an ffuf `-ac` calibration string reported as a real result's input label. pentest-mcp keys on `url`, so it never became a discovery.
- **Finding identity** (`evidence.py`, `server.py`).
  - Identity is (origin, normalized path, `finding_type`); when the type is unknown, the tool stands in for it.
  - Merges union the evidence, keep the other report under `merged_reports`, and append history.
  - `finding_add(finding_type=…)` is optional. Legacy records are matched.
- **Metrics** (`metrics.py`, `skills.py`).
  - Skill loads are classified by outcome: `unindicated_at_load` / `justified_by_later_use` / `unnecessary`.
  - New `native_skill_context_bytes` (`skill_loading_overhead_bytes` only ever counted methodology bytes).
  - The transcript vs metrics byte difference is reconciled exactly (51 B envelope per response + escaping).
- **Test isolation** (`tests/test_local_first.py`, `tests/run_all.py`).
  - A suite ran `scan_quick`/DNS against the real engagement named by `sessions/_current.json`.
  - Every suite now gets a throwaway store, and `run_all.py` fails if the real `sessions/` changes.

### Not applied (described in PILOT_REPORT §7)
- Merging the existing duplicate `fnd-bbb420cd0c34` into `fnd-4a34cef77039`.
- Acknowledging the one-time `null → e7377070…` scope transition the old bug left in the checkpoint.
- 4 stray test executions (trace seq 8–11, chain seq 24–31) appended to `val-web-1` by the old non-isolated suite. They are integrity-valid; the Step 7 prefix (seq 23 `43a34445…`) is unchanged.

### Verified
- Targeted: `test_step8_stabilization.py` **57 passed, 0 failed, 0 skipped**. It uses the real local web lab and real ffuf, plus a genuine fresh-subprocess resume. Directly affected suites, all green: test_scope 177, test_engagement_state 80, test_phase3_dns 42, test_artifact_index 116, test_p4_evidence 21, test_metrics 67, test_native_skills 122 (+1 opt-in skip), test_p6_web 154, test_evidence_field_collisions 22.
- **Full regression (`tests/run_all.py`): 1334 passed, 0 failed, 6 skipped. The real `sessions/` tree was untouched (guard).** The skips are unchanged: 5 uninstalled binaries, 1 opt-in live model check. Previous baseline: 1255.
- Also fixed: `test_evidence_field_collisions.py` printed no `PASS=` line, so `run_all.py` scored it as a failure. It had never been run under `run_all.py` in Step 7.
- `evidence_verify(full)` on val-web-1: integrity ok, 15/15 files, 31 events, 0 issues.

### Limitations
- Integrity is not authenticity: no independent anchor has been configured.
- `/.git/HEAD` was not discovered: wordlist/recursion coverage.
- `/config.php.bak` is not in the stored evidence: `-e .bak` yields `config.bak`.
- `/backup.zip` remains an unverified candidate.
- `shell.py` keeps its shell registry at the fixed `sessions/_shell_sessions.json`, outside `PENTEST_MCP_SESSIONS_DIR`. It is excluded from the real-sessions guard.

## Step 7 — Context-efficiency benchmark & pilot remediation

Report: `benchmarks/reports/PILOT_REPORT.md`. No API usage: the user is on a subscription, so every harness makes 0 model calls.

### Delivered
- **`benchmarks/harness/context_bench.py`:**
  - drives the real server in-process against the P6/P7 localhost labs, in about 11 s;
  - measures the exact MCP result bytes of an optimized workflow (resume → one skill → one methodology item → tools → search → grep-scoped read → finding → checkpoint);
  - compares them with a modelled naive workflow built from the same on-disk data;
  - output goes to `benchmarks/results/context_efficiency.{json,md}` (via `report.py`).
- **`benchmarks/harness/transcript_usage.py`:**
  - reports *actual* API-reported token usage, peak context and per-tool result bytes from the transcripts Claude Code already writes;
  - honours `CLAUDE_CONFIG_DIR`.
- **`benchmarks/harness/skill_inventory.py`:** a read-only audit of the global skills and plugins, written to `benchmarks/results/global_skill_inventory.{json,md}`.
- **`benchmarks/validation/REAL_SESSION_WORKFLOW.md`:** the prepared one-session interactive validation against the local web lab.

### Results (bytes measured; tokens are 4 B/token estimates)
- **Naive → optimized:**

  | Scenario | Naive | Optimized | Saved |
  |---|---|---|---|
  | CTF service recon | 215 KB | 49 KB | 77% |
  | Web enumeration + follow-up | 282 KB | 42 KB | 85% |
  | Fresh-session resume | 368 KB | 19 KB | 95% |
- **Loading:** one skill (≤3.3 KB of 20.7 KB) and one methodology item (≤4 KB of 106 KB) per scenario.
- **Retrieval:** one grep-scoped artifact read (≤1 KB) instead of 20–28 full reads.
- **Resume:** 7.0 KB.
- **Reuse:** after the fix, the web follow-up and resumed session send 0 target requests (161 before); cache hit rate is 50% and 57%.
- **Global skills:** 866 user skills give a names-only listing of 36.7 KB (≈9k tokens, estimated) resident per request, about 6× pentest-mcp's own guidance. About 9% fit pentest-mcp and 11% conflict with its hard rules. A reversible isolation (`CLAUDE_CONFIG_DIR`) is proposed, not applied.

### Fixed (found by the benchmark)
- **Payload keys collided with record metadata.**
  - `web_dir_scan` `web_results` used `"tool"`; it is now `"engine"`.
  - Screenshot `proxy_log` used `"target"`; it is now `"final_url"`.
  - The verifier excludes metadata keys, so genuine evidence verified as `modified`. This gave false `tampered`, `artifact_read` refusals, and a self-invalidating scan cache for `web_dir_scan`.
- **Defence in depth:** `evidence.RESERVED_RECORD_KEYS`, shared with the verifier, plus `_safe_payload()`, which stores any future collision as `payload_<key>`. Non-colliding payloads, and therefore existing ids, are unchanged.
- **Audit:** all production evidence call sites were checked and only these two collided. No existing engagement contained affected evidence.

### Verified
- **New suite:** `test_evidence_field_collisions.py`, 22/0/0. It covers integrity, `artifact_read`, cache hit with 0 requests, screenshot proxy log, the guard, and a static audit of call sites.
- **Relevant suites** re-run individually, 519 passed / 0 failed / 5 skipped:
  - P4: 21
  - P5 trace: 22, replay: 17
  - P6 web: 154, close-out: 78 + 5 skips
  - artifact index: 116
  - evidence integrity: 89
- **Not re-run:** the full regression.

### Pending / limitations
- **Real interactive session not yet run.** Before it, Claude Code must be restarted: two pentest-mcp server processes from Nov 30 still serve the pre-Step-1 tool set to open sessions.
- **The naive arm is modelled**, not an observed Claude run. The token estimates are not real token counts.
- **The skill-relevance split** is a keyword heuristic.

## Architecture step 6 — Evidence integrity, SHA-256 hash chain & tamper detection

### Audit (reused, not duplicated)
The existing mechanisms were:
- content-addressed evidence (payload SHA-256 = id);
- `artifact_index.verify_evidence` (payload/blob hash, cached) and its unchained `integrity` table;
- `raw/tampered/` quarantine on re-store;
- trace `seq` and `output_sha256`.

The gaps were:
- no chain or manifest;
- no file-level hash, so metadata edits (`tool`, `target`, `created_at`) went undetected;
- capsules without an engagement id, evidence file hashes or an integrity hash, and built without checking their evidence;
- out-of-band finding edits and rewritten trace history undetected;
- no anchors.

Reference study and design are in `references/audit/evidence-integrity.md`.

### Architecture
- **`evidence_integrity.py`** maintains `sessions/<slug>/integrity/` with:
  - `manifest.jsonl` (the chain) and `manifest.lock` (the flock covers read-tail plus append);
  - `state.json` (stat → sha cache);
  - the directories `reports/`, `incidents/`, `anchors/`, `exports/` and `torn/`.
- **Hash chain format:** canonical JSON (sorted keys, `,` `:` separators, UTF-8, `ensure_ascii=False`).
  - `event_hash` = SHA-256(canonical event without `event_hash`); `prev_hash` is the previous `event_hash`, or `GENESIS`.
  - Fields: `v`, `seq`, `event`, `engagement`, `artifact_id`, `relative_path`, `content_sha256`, `file_size`, `ts`, `meta`, `prev_hash`, `event_hash`.
  - `meta` holds ids, statuses, counts and hashes only; free text is redacted to `<redacted:free-text>`, and registered secrets never appear.
- **Writes:** one `os.write` of a complete line on an `O_APPEND` descriptor, then `fdatasync` (`PENTEST_MCP_INTEGRITY_FSYNC=0` disables it), all under the lock.
  - A torn final record is preserved byte-exact in `torn/`, only the incomplete trailing bytes are cut, and a `recovery` event is chained.
  - A complete but corrupt record is never rewritten. The next event links to `UNPARSEABLE:<sha>` and is flagged.
- **Hooks (never raise into the caller):**
  - evidence and blob writes, tampered-file quarantine;
  - every finding save (add, update, link, capsule id);
  - capsule creation;
  - explicit engagement checkpoints, with a trace-prefix snapshot (auto/stale checkpoints are not chained);
  - metrics and manifest exports, and anchor export.
- **Retrieval:** `artifact_read`, the scan cache and capsule building all go through `check_evidence` (content address + manifest file hash, stat-cached). Modified evidence is refused unless explicitly overridden, and the response is then marked.
- **Legacy evidence** (stored before Step 6) is adopted on the first verify, but only if its content address checks out. Otherwise it is refused and reported.

### Proof capsule verification
- **Capsule v2 fields:** `capsule_id`, `engagement`, `finding_id`, `evidence_ids`, `evidence_hashes` (file and blob SHA-256 per evidence), `execution_refs` (runs, tool), sanitized reproduction data, `created_at`, and `integrity_sha256` over the canonical capsule.
- **Building:** every referenced evidence is checked first. If any check fails, building is **refused** (no valid-looking capsule from modified evidence).
- **Reading:** `get_capsule` and `finding_capsule` return `integrity_status`:
  - `valid`;
  - `compromised` (capsule edited, evidence changed or missing, or a foreign engagement);
  - `legacy` (pre-Step-6 capsule without hashes).

### Anchors
- `evidence_anchor(out_path=...)` writes `{engagement, seq, event_hash, events, evidence_files, created_at, anchor_sha256}` locally and to the given path.
- **Keep a copy outside the engagement directory:** another disk, a password manager, a ticket or a printed hash.
- `evidence_verify(anchor=path)` reports a match, `chain_rewritten_since_anchor` (the event at the anchored seq has a different hash), `chain_truncated_since_anchor`, `anchor_foreign` or `anchor_unreadable` (including a modified anchor file).

### Threat model
- **Detected:**
  - accidental corruption;
  - modified evidence content, and modified evidence metadata;
  - removed evidence, unrecorded files and symlinks;
  - modified, missing or reordered chain events and broken links;
  - foreign-engagement events or references;
  - modified or compromised capsules;
  - out-of-band finding edits;
  - rewritten trace history (prefix snapshot);
  - torn writes.
- **Not prevented:**
  - **An actor with unrestricted write access can rebuild the entire chain consistently.** Verification without an anchor then passes the chain checks; this is demonstrated in the tests. Only an independently stored anchor reveals it. The content address still catches payload edits independently, unless the actor also re-addresses the evidence.
  - Hashes provide integrity, not authenticity: there are no signatures or keys, and timestamps are local clock values.
  - Incremental verification trusts unchanged `(inode, mtime_ns, size)`. A same-size edit with a forged mtime needs `--full`, which is also tested.
  - A finding save and its chain event are two steps, so a verify running exactly in between can report a transient out-of-band edit that clears on the next run.
  - No network or cloud storage is involved; anchors are the user's responsibility.

### Performance (measured)
- **Chaining each evidence write** (hash, lock, append, fdatasync) costs about 7 ms per item on this disk with fsync enabled.
- **Full verify, 600 evidence files:** 0.10 s (307 KB hashed).
- **Incremental verify, 600 files:** 0.09 s, with 0 files re-hashed.
- **Streaming:** SHA-256 of a 64 MiB blob with under 8 MiB peak memory; a full verify including the 64 MiB blob takes 0.07 s.
- **Full regression wall time:** 4m26s.

### Verified (89 tests)
- **Hashing:** streaming SHA-256 equals hashlib; canonical form; event hashes independently recomputable; links; seq 1..n from GENESIS; per-engagement chains.
- **Large files:** 64 MiB streaming with bounded memory.
- **Tamper detection:**
  - single-byte modification, with the incident and chained tamper event (not re-chained on repeat) and the original preserved;
  - **metadata-only modification**, which the payload hash alone misses, refused by `artifact_read`;
  - removed evidence.
- **Chain tampering:** reorder, missing events, modified event, foreign-engagement event.
- **Capsules:** fields and file hashes; edit → compromised; evidence change or removal → compromised; regeneration from modified evidence refused.
- **References:** cross-engagement and missing evidence references.
- **History:** reclassification leaves raw evidence byte-identical, with chained updates; out-of-band finding edit detected; checkpoint plus trace snapshot; rewritten trace detected.
- **Torn and corrupt records:** torn final record recovered with the valid prefix byte-identical and the fragment preserved byte-exact; corrupt final record detected and never rewritten, with the next event flagged.
- **Anchors:** match; match after legitimate appends; a consistent full rebuild passes without an anchor but is caught with one; truncation; modified anchor file.
- **Incremental verification:** 0 re-hashes when nothing changed; cache invalidated by a change; same-size edit with forged mtime caught by `--full`.
- **Metrics, concurrency and redaction:**
  - metrics recorded;
  - 4 processes × 30 writes give an intact chain (120 events, no forks or gaps);
  - no secrets in the manifest, reports or incidents, and free-text metadata is redacted.
- **Symlinks and legacy evidence:** existing and dangling symlinks flagged; legacy adoption, with tampered legacy evidence refused.
- **Interfaces:** MCP, CLI and script parity; CLI exits 2 on tampering; the export returns a path.

### Limitations
- **Chain size:** grows with every evidence, finding save and explicit checkpoint, with no compaction or rotation. Parsing is linear in manifest size, which is fine for thousands of events.
- **Adoption:** pre-Step-6 evidence is baselined at adoption time, so its earlier history cannot be proven.
- **Bucket pointer files** (`findings/<priority>/…`) are derived and not chained. The P4 per-finding `evidence_ids` are covered through the finding files.
- **Index and trace coverage:** the SQLite index (derived) and the metrics files are not chained. The trace is covered by prefix snapshots at explicit checkpoints and anchors, not per event.
- **`THIRD_PARTY_NOTICES.md`** is unchanged, because no third-party code or text was incorporated.

## Architecture step 5 — Native Claude Code skills & context optimization

### Audit findings
- **Claude Code 2.1.333 is installed** and registers `pentest-mcp` as a stdio server.
- **MCP tool schemas are already deferred:** names stay resident and schemas load through ToolSearch.
- **No `CLAUDE.md` or `.claude/` existed.**
- **Baseline tool metadata:** 92 tools, 59,547 B (`references/context-baseline.json`).
- **HTB:** the client was already lazy, but the 6 HTB and 4 writeup tools were always registered.
- **Gap in the MCP finding tools:** they could not link *existing* evidence ids, although the core functions support it.
- **Notes:** reference study and plan in `references/audit/native-skills.md`.

### Delivered
- **Native skills:** 10 files under `.claude/skills/`. Each has trigger and "Do NOT use" frontmatter, a body of 1.5–1.9 KB, and starts with `skill_context(name)`.
- **`CLAUDE.md`** (2,814 B): purpose, modes, hard rules, the progressive workflow, architecture.
- **`methodology/native_skills.yaml` registry:** maps skills to methodology ids, trees and reuse tools, with no methodology content. Documented in `references/SKILL_REGISTRY.md`.
- **`skills.py`:**
  - `skill_suggest` derives signals from `methodology.Context`, `methodology_next`, the artifact index, findings and output flags. Bug bounty without scope fails closed.
  - `skill_context` returns mode-filtered, signal-relevant methodology ids (reference *names* only), `methodology_next` steps and `reuse_first` artifacts, and meters suggested / unnecessary / wrong-mode loads.
  - `skills_validate` and `context_report`.
- **MCP:** new tools `skill_suggest`, `skill_context`, `context_report`.
  - 37 descriptions shortened, with restrictions kept.
  - Schema compaction: cosmetic `title` keywords and `anyOf`-null wrappers removed; pydantic validation unchanged.
  - HTB and writeup tools moved to optional groups (`PENTEST_MCP_TOOL_GROUPS`, `PENTEST_MCP_ENABLE_HTB`), reported by `config_status`.
  - Defaults: 85 tools. With all groups: 95.
- **Finding tools:** `finding_add(evidence_ids=[...])` and `finding_update(add_evidence_ids=[...])` now accept existing evidence ids, validated against the engagement.
- **Hardening found along the way:** strict id formats in `evidence.load_evidence`, `get_finding` and `get_capsule`. Previously an id such as `../../x` could read arbitrary JSON files.
- **CLI and scripts:** `ctf-recon skills list|suggest|context|validate`, `ctf-recon context report`, and `scripts/skills/*`.
- **Metrics:** `skill_suggest` and `skill_context` events, plus a `skills` section in `metrics_summary`.

### Measurements (bytes measured; tokens are ~4 B/token estimates)

| Item | Before Step 5 | After Step 5 |
|---|---|---|
| MCP tool metadata (description + schema) | 92 tools / 59,547 B (~14.9k tok) | 85 tools / 32,478 B (~8.1k tok), **−45.5%** |
| — descriptions | 20,218 B | 13,999 B |
| — schemas | 39,329 B | 18,479 B |
| Resident tool names | ~2.9 KB (92) | 2,629 B (85) |
| L1 resident guidance | none | CLAUDE.md 2,814 B + skill metadata 3,475 B = 6,289 B (~1.6k tok) |
| L2 per skill (on demand) | — | 1,485–1,925 B (avg 1,692) |
| L3 methodology if loaded wholesale | 66,827 + 5,921 refs + 15,060 trees = 87.8 KB (~22k tok) | loaded per step |
| Sample investigation (SMB on a CTF box) | — | 1 suggest (1.9 KB) + 1 skill context (1.5 KB) + 2 methodology loads (2,985 B), with 0 unnecessary skill loads, versus ~22k tokens if all methodology were loaded (estimate) |

With deferred loading active, the metadata reduction is realised **per tool actually loaded** (≈ 45% smaller on average). The resident name list shrank by the 7 net-removed default tools. **Exact token savings cannot be stated from byte counts**; no API usage data was collected here.

### Verified
- **Step 5 suite:** 122 passed, plus 1 opt-in live check, which was run once and passed.
- **Discovery and metadata:** registry, file and catalog consistency; activation and exclusion text; required sections; body budgets; `CLAUDE.md` < 3 KB with the required topics.
- **Missing or invalid skills:** missing file, no frontmatter, name mismatch, short description, missing entry call, invalid YAML, unregistered directory, unknown tree, mode or methodology id, broken registry.
- **Selection:** fresh engagement, 445, HTTP, LDAP + Kerberos, API endpoints, JWT (including inside an Authorization header, detected via a type marker; the token itself is never indexed), candidate → validation, verified → reporting. Selection never executes anything.
- **Mode separation** in both directions, including bug bounty without scope failing closed.
- **Progressive loading:** only signal-relevant ids are offered, with no bodies in Level 2. A Level-3 section load is under 5% of all methodology. API work loads only the API reference.
- **Methodology integration:** next steps come from `methodology_next`, and the registry references only catalog ids.
- **Reuse before rescan:** previous scan artifacts are surfaced.
- **MCP registration:**
  - 85 tools by default and 95 with groups; `ENABLE_HTB` enables HTB only;
  - all core tools are present, and every required parameter is still in its schema;
  - descriptions are ≤ 250 chars, metadata is ≥ 40% smaller, and security restrictions are present.
- **HTB:** no HTB client is created during initialization, and HTB functions are preserved (clean auth error without a token).
- **Validation and hardening:** null is accepted and a wrong type rejected; finding ↔ evidence linking works; traversal ids are rejected.
- **Metrics:** skill metrics and context report checked, plus CLI and script parity.
- **Live:** the installed Claude Code discovers all 10 project skills, by a headless check and in the live session's skill list.

### Fixed during verification
1. **Schema compaction regression (caught by the tests before release):** stripping every key named `title` also removed parameters *named* `title` (`finding_add`, `hypothesis_add`). Compaction is now schema-aware, and a check that every required parameter is in its schema is permanent.
2. **Registry validator:** registry-level checks (modes, trees, ids) were skipped when the SKILL.md file was missing or broken; they now always run.
3. **Pre-existing scope-proxy bug, made visible by the new run_all logs:** the proxy serves one request per client connection but forwarded upstream keep-alive headers. Keep-alive clients could reuse the closing connection, and the next request was lost ("server disconnected without sending a response"); this was intermittent in `test_scope`. The proxy now announces `Connection: close` (WebSocket 101 untouched). A regression check of 25 clients × 2 requests is in place.
4. **`run_all.py`** keeps the full log of a failing suite (`tests/logs/<suite>.log`).

### Limitations
- **Claude Code's own skill loads are not observable** by the MCP server. Skill usage is measured through `skill_context` (each skill's mandatory first call), so a skill read without calling it is not counted.
- **Signal weights are heuristic.** Several skills can apply at once; ordering prefers the more specific skill. `skill_suggest` lists all applicable ones.
- **api-security in CTF mode** has tools and trees only: the API, authn and authz methodologies are bug-bounty scoped in the P8 catalog.
- **Compacted schemas no longer advertise `null` as allowed.** The server still accepts it; Claude simply omits optional arguments.
- **Optional groups need a server restart** to change (registration happens at import).
- **No exact token figures:** API usage data was not collected; all token numbers are byte-based estimates.

## Architecture step 4 — SQLite FTS5 artifact index & scan reuse cache

### Delivered
- **Audit, reference study and plan:** `references/audit/artifact-index.md`.
- **`artifact_index.py`:** `state/artifact_index.sqlite`, one per engagement.
  - **Tables:** `docs`, a contentless FTS5 table, `rel`, `sources`, `integrity`, `verify` and `search_log`.
  - **Storage settings:** WAL, explicit transactions and a 30 s busy timeout. `synchronous=OFF`, because the index is a rebuildable cache. The WAL is bounded by a TRUNCATE checkpoint above 4 MB.
  - **Incremental sync:** a stat pass first, with SHA-256 only when `(mtime, size)` changed; store hooks index new items. The trace is indexed by byte offset and a torn final line is never consumed.
  - **Engagement and schema identity:** stored in the `meta` table. Foreign, corrupt or unknown schemas are quarantined and rebuilt.
  - **Scope labels:** recomputed from the current policy whenever the scope hash changes. They are informational only; authorization still goes through the central gate.
- **`artifacts.py`:**
  - `artifact_search` uses FTS5 with filters, pagination, metadata-only mode, bm25 relevance and source-cut, redacted snippets. Regex mode keeps the old linear scan.
  - `artifact_list`, `artifact_metadata` and `asset_show` now come from the index.
  - `artifact_read` verifies integrity first, and refuses symlinks, path traversal and out-of-tree blob paths.
  - New: `artifact_related`, `artifact_reindex` and `artifact_search_history`.
  - `engagement_resume` uses the index for artifact metadata.
- **`scan_cache.py`:** one fingerprinted reuse mechanism.
  - P6: `inventory.cache_*` delegates to it; previously the key ignored scope, version, mode and wordlist content.
  - P7: all 7 enumerators use it via `services/core.reuse()`, called after the scope gate, with storage in `core.finalize`. They gain `force` and `max_age` parameters (MCP and `--force` / `--max-age` in the CLI).
  - A hit becomes one trace op pointing at the original run, plus metrics.
- **P4 fix:** `store_evidence` used to return an existing content-addressed file without checking it. A modified file was therefore silently reused.
  - It is now verified first. A modified file is moved to `raw/tampered/` (preserved as-is, with an incident line), and the genuine record is written back.
- **Interfaces:** 92 MCP tools. CLI: `artifact search|list|read|meta|show|related|reindex|history`. Scripts: `scripts/artifacts/artifact_{related,reindex,search_history}.py`.

### Verified (116 tests, plus the full regression of 1042 passed / 0 failed / 5 skipped)
- **FTS5 and indexing:** FTS5 with `contentless_delete` is available, and all 7 document types are indexed.
- **Search coverage:** nmap, ffuf/dirscan, DNS, HTTP, endpoints, services, findings (title and notes), hypotheses and methodology.
- **Ranking, filters and pagination:**
  - relevance falls in (0, 1] and denser or title matches rank higher;
  - every filter works: scope_status, target, type, tool, finding, service, endpoint and both ends of the date range;
  - pages are disjoint, and metadata-only rows carry no content.
- **Incremental indexing:**
  - a no-op sync re-indexes nothing, and new evidence is indexed immediately;
  - content-addressed duplicates produce one document;
  - finding update, reclassification and linking are reflected;
  - removal deletes the document and records an integrity event.
- **Rebuild and recovery:** rebuild after the database is deleted; full reindex; garbage database quarantined and rebuilt; a foreign engagement's database (main + WAL) rejected.
- **Isolation and concurrency:** engagement isolation holds; 4 processes × 25 stores with searches lose nothing (100/100).
- **Secret exclusion**, checked against the FTS vocabulary itself: registered secrets, sensitive-key values, JWTs and `key=value` secrets are absent, while ordinary text is still indexed.
- **Integrity:**
  - a single-byte modification makes reads refused; an explicit override marks the response;
  - the integrity event is recorded and the search row flagged;
  - the verification cache is invalidated.
- **Path safety:** symlinks are neither read nor indexed; out-of-tree blob paths and traversal ids are refused.
- **Relations:** finding → evidence, hypothesis and run; evidence → producing run; endpoint → HTTP evidence; service → runs. `metadata.references` comes from the index.
- **P7 reuse, tested against the real SMTP emulator:**
  - hit with no traffic; one execution plus one op, with no duplicate trace events;
  - `force` re-probes; changing args, `max_age`, scope hash, mode, port, binary version, credentials or wordlist content each produces a miss;
  - volatile args do not split the cache;
  - unreachable runs are never cached;
  - tampered original evidence → the entry is rejected, the tampered file is preserved and the genuine record restored;
  - the scope gate runs before the cache (a denied target is never served from it);
  - no reuse across engagements.
- **Metrics and interfaces:** metrics events are recorded; MCP, CLI, script and library return identical results.
- **Scale:** 1,500 evidence files stored and indexed in about 3.3 s, exact and broad searches in about 110 ms, database about 4 MB.

### Review of the two adjusted P6 close-out assertions
1. **`artifact_list` row keys:** the exact key set became "required ⊆ keys ⊆ an allowed whitelist" (adding `name`, `type`, `scope_status`, `integrity`).
   - The intended property (compact rows with no content fields) is still enforced by the whitelist and the unchanged `< 4000 bytes` check.
2. **Secret search:** previously the bearer token was found and the snippet sanitized. Now the bearer token and the cookie value are **not searchable at all** via FTS (stronger), and the regex path still finds and sanitizes them.
   - The vocabulary-level check in `test_artifact_index.py` adds further coverage.

### Limitations
- **Snippets** are cut from the source at query time. For inventory-type documents that means parsing the inventory JSON, which costs a few ms per returned row.
- **FTS5 tokenization** is word-based (`unicode61`). Substrings inside a token need `prefix*` or `regex=True` (the linear scan).
- **Index durability:** `synchronous=OFF` means an OS crash or power loss can corrupt the index. Such corruption is detected (`quick_check` in reindex, or an open error) and rebuilt; the filesystem is unaffected.
- **Binary identity** is path + size + mtime, not `--version` output. A reinstall that preserves mtime would not invalidate the cache.
- **Cache entries are summaries:** a hit returns the stored response summary (raw output stays in the original evidence, read via `artifact_read`). The default `max_age` is 24 h.
- **Scope labels** in the index reflect the current policy and never authorize anything. Old scope versions are not kept per document.
- **Tamper detection** is per file and at read time only. Hash chaining and manifest-level detection are Step 6.

## Architecture step 3 — Usage metrics & token-efficiency monitoring

### Delivered
- **`metrics.py`:** a per-engagement, append-only `metrics/events.ndjson` (flock).
  - Size-based rotation to gzip segments, with an exact `rollup.json` that is rebuilt from the segments if corrupt.
  - A field whitelist plus secret redaction; free-text queries are stored only as hashes.
- **Hooks (observe-only, all wrapped so they never raise):**
  - the MCP response meter (tool-manager `call_tool` → serialized bytes per tool);
  - `trace.record_tool_run` → executions by status;
  - `artifacts` → reads, searches and index cache;
  - `webcore.cached_result` → scan cache hits and misses;
  - `methodology._meter` → now writes `methodology_load` events (replacing the old `metrics.ndjson`);
  - the engagement checkpoint and resume.
- **`output_flags.py`:** 7 flag types, detected structurally from the tool result inside `trace.finalize_tool`.
  - Stored in `metrics/flags.ndjson`; review decisions are appended.
  - `false_positive` suppresses identical future flags, which stay recorded with `suppressed_by`.
  - Flags never create or modify findings, evidence, the trace output hash, scope or execution.
- **Reporting:** `metrics_summary` and `metrics_export`, `output_flags_list` and `output_flags_show`, plus `output_flag_review`.
  - Available via MCP (5 new tools, 89 total), `ctf-recon metrics|output-flags` (the existing `flags` command is the CTF flag extractor, so the new one is named `output-flags`), and `scripts/metrics/`.
  - `engagement_summary` includes a compact metrics block.
- **Token-efficiency analysis:**
  - stored vs. returned bytes and their ratio;
  - estimated context savings (raw evidence bytes minus artifact bytes returned, labelled as an estimate);
  - artifact reuse % and coverage %;
  - duplicate scans avoided and cache hit rate;
  - average and maximum MCP response size;
  - skill loading overhead;
  - resume context size.
- **Measured vs. estimated:** bytes are measured everywhere. Tokens appear only as `estimated_*` (4 bytes/token heuristic), with an explicit note.

### Verified (67 tests)
- **Byte accounting:** the MCP response meter equals the serialized bytes; artifact bytes read vs. returned; `MAX_READ` never returns an oversized field whole; full retrievals are counted.
- **Execution status split:** failed, denied and skipped are counted separately.
- **Searches:** metered by hash only.
- **Index cache:** hits and misses recorded.
- **Disk storage:** measured from the files themselves.
- **Methodology, checkpoint and resume sizes:** all recorded.
- **Scan cache (real web lab):** miss then hit, the hit sending no requests; `force` bypasses it.
- **Flag detection:** every type is detected, including a real catch-all vhost from the lab.
- **False-positive handling:**
  - varied normal output, small result sets and well-formed nmap output raise no flags;
  - flags create no findings and don't touch evidence or the trace;
  - review is append-only, and suppression is targeted to the decided flag.
- **Secret redaction:** registered secrets, JWTs and non-whitelisted fields are absent from metrics and flags.
- **Rotation:** aggregates stay exact across rotation; a corrupt rollup is rebuilt; a torn final line is tolerated; export includes the segments.
- **Concurrency:** 4 processes × 400 events with rotation lose nothing.
- **Isolation and interfaces:** engagements are isolated; the CLI, script and MCP give the same results; with no engagement, nothing is written.

### Performance
`finalize_tool` takes about 8 ms on average at 500 trace events and about 22 ms at 3,000 (metrics + flags + checkpoint hook). The cost is dominated by the cross-target identical-output lookup, which reads the trace.

### Limitations
- **Token figures are estimates.** No authoritative tokenizer or API usage data is available locally.
- **MCP bytes are measured at the server** as the serialized `CallToolResult`. Claude Code's own framing and tool-schema overhead are not included.
- **"Artifact cache" hit/miss** measures the artifact metadata index (P6 `_index`). Step 4 replaces it with the SQLite index and will keep the same events.
- **The scan cache covers only the P6 web tools.** The P7 service reuse cache is Step 4.
- **Flag thresholds are heuristics.** At least 10 rows are needed for any distribution judgement, and at least 80% identical counts as repeated. A flag is a review hint only.
- **The cross-target detector reads the trace**, so its cost grows with trace length (see Performance).

## Architecture step 2 — Engagement state, summary & resume

### Delivered
- **Module:** `engagement.py`, an independent implementation. Study notes are
  in `references/audit/state-resume.md`.
- **Seven functions:** `engagement_summary`, `engagement_resume`,
  `checkpoint_create`, `checkpoint_read`, `hypothesis_add`,
  `hypothesis_update` and `hypothesis_list`. Each is available through MCP,
  `ctf-recon engagement|checkpoint|hypothesis …` and `scripts/engagement/`.
- **`sessions/<slug>/state/`:**

  | File | Content |
  |---|---|
  | `checkpoint.json` | compact JSON, at most 4000 B |
  | `resume.md` | at most 4000 B |
  | `hypotheses.json` | hypothesis store |
  | `progress.json` | larger derived progress |

- **Checkpoint contents:**
  - engagement, target, mode, phase;
  - scope reference (origin, SHA-256, rule count);
  - last activity and trace sequence;
  - counts;
  - completed and failed investigations (latest status per tool+target);
  - open hypotheses;
  - key findings (by priority, then severity);
  - relevant artifact ids;
  - outstanding paths and the next recommended step (preferring work without
    existing artifacts);
  - a `scope_changed` record, and `omitted` counts when lists were trimmed.
- **Derived, not duplicated:** built deterministically from the trace,
  findings, P6/P7 inventories, P8 status and hypotheses. It holds ids and
  one-liners only; raw output stays in evidence and history stays in the
  trace.
- **Automatic updates:** a `trace.record` hook covers executions and
  finding, methodology and hypothesis ops. It is debounced to at most once
  per second per engagement; reads detect staleness through the trace
  sequence and the hypotheses file's mtime. Session start, resume and
  completion (`session_set_phase('done')`) always rebuild. Writes are atomic
  and flock-guarded.
- **Recovery:**
  - missing checkpoint → rebuilt;
  - corrupt checkpoint → quarantined (`corrupt-*.json`) and rebuilt;
  - foreign checkpoint (identity mismatch) → rejected and rebuilt;
  - corrupt or missing `hypotheses.json` → rebuilt from the full hypothesis
    snapshots that every change writes into the trace.
- **Hypotheses:** stable ids (title + target; duplicates merge), five
  statuses, references validated against the engagement, and history plus
  notes. `supported` requires supporting evidence; nothing changes status
  automatically.
- **Resume:** runs the seven steps of the spec, records only an
  `engagement_resume` op, and returns `executed: false`. Its output stays
  under about 9 KB.

### Verified (80 tests)
- Checkpoint creation and every update trigger: execution, failure, finding
  create/update, methodology, hypothesis, automatic hook, completion.
- Size limits under heavy load: 80 services, 150 findings, 120 executions
  and 60 hypotheses still fit in 4 KB, with omissions recorded, priorities
  kept and no data lost.
- Hypothesis lifecycle and its guards.
- Missing, corrupted and foreign checkpoints; hypotheses recovered from the
  trace; deterministic rebuild.
- Scope hash: a re-imported file is flagged on resume and acknowledged once
  presented; tamper warning; inline-scope change detected.
- Resume executes nothing.
- Persistence across processes.
- Concurrent writers: 3 processes × 12 hypotheses with no lost updates.
- Per-engagement isolation.
- CLI, script and MCP parity.
- P4–P8 integration.

**Performance:** a rebuild takes 0.15 s at 1,000 trace events and 0.34 s at
5,000 (with 200–400 findings); the checkpoint stays at about 3.99 KB.

### Limitations
- **Rebuild cost:** each rebuild reads the whole trace, growing roughly
  linearly. That's fine for thousands of events; very long engagements would
  benefit from an incremental build, maybe with the Step 4 SQLite index.
- **Debounce window:** with a 1 s debounce, the file on disk can lag by up to
  one event burst. Every API read refreshes it first, so only direct file
  reads can see a lagging copy.
- **Hypothesis id:** derived from title + target. Renaming a hypothesis means
  adding a new one and rejecting the old.
- **Recovery from the trace** covers hypotheses only. Findings, inventories
  and status keep their own P4/P6/P7/P8 stores and have no second copy.
- **Scope-change flag:** shown once by `engagement_resume`, then marked
  acknowledged. The change itself remains visible through `scope_show`'s
  history.

## Architecture step 1 — Scope policy (bug-bounty scope files)

### Delivered
- **Engine and files:** `scope.py` (independent implementation; the study notes
  are in `references/audit/scope-matching.md`), `SCOPE.md` and
  `examples/scope.example.yaml`.
- **Engagement start:** `session_start(scope_file=…)` (MCP and CLI
  `--scope-file`).
- **Interfaces:** `scope_validate`, `scope_show`, `scope_check` and
  `scope_summary` (MCP, `ctf-recon scope …`, `scripts/scope/`).
- **Supported rules:**
  - exact hosts;
  - `*.` wildcards on label boundaries (apex not implied, IDN normalized);
  - IPv4/IPv6 addresses and CIDRs (IPv4-mapped normalized; CIDR targets must
    be fully contained);
  - URL path scopes matched on segment boundaries under every decoding
    interpretation (dot-segments, `%2e`, double encoding, backslashes, matrix
    parameters);
  - ports and protocols (`schemes`), validated independently;
  - per-target rate limits, concurrency, methods, `forbid_tools` and
    `allow_state_change`.
- **Exclusions:** evaluated first and conservatively; they always win.
- **Persistence:** byte-for-byte read-only original plus SHA-256 (re-verified
  on load, with the cache keyed on the original's mtime, size and inode),
  `normalized.json`, `history.ndjson` and `validations.ndjson`.
- **Fail-closed cases:**
  - missing or invalid bug-bounty scope;
  - a tampered original;
  - a normalized scope copied from another engagement.
- **Centralized enforcement:** `Config.scope_check()` is the one decision
  point; `in_scope`, `scope_status` and `policy_denial` delegate to it. It is
  used by:
  - the runner (including per-target `forbid_tools` and stray IPs in
    commands);
  - `webcore` (every request and redirect hop, method restrictions, and a
    check that the HTTP client parses the same host);
  - the scope proxy (per-request URL checks; CONNECT refused for
    path-restricted hosts);
  - DNS (passive subdomain enumeration allowed for a wildcard base; the apex
    is not authorized for active DNS);
  - P7 enumerators (host + port + tool);
  - nmap (allowed ports must be named explicitly; excluded ports are added
    via `--exclude-ports`);
  - `web_dir_scan` (wordlist filtered against path rules; recursion refused);
  - katana and P7 external tools (per-target rate cap).
- **Isolation:** the active engagement is pinned per process
  (`PENTEST_MCP_ENGAGEMENT` for explicit pins). Inline scopes are owned by
  their engagement and never inherited.

### Verified (175 tests)
- Wildcard boundaries and root domains.
- URL path prefix confusion and traversal.
- Authority tricks: userinfo, backslash, whitespace, look-alike hosts.
- Exclusion precedence: hosts, wildcards, paths, CIDR overlap, port-specific
  exclusions.
- Ports and schemes checked independently; IPv4/IPv6/CIDR.
- Restriction merging.
- Malformed files, including several errors reported at once.
- Persistence and tamper detection.
- Web integration against the local lab:
  - redirect into an excluded path blocked;
  - dir-scan never touches excluded paths;
  - method restriction beats explicit approval;
  - scope proxy behaviour;
  - per-target rate pacing and the scanner rate cap;
  - forbidden tool;
  - CTF exclusions.
- CNAME: out-of-scope and changed CNAMEs refused; destinations never
  authorized.
- DNS gates.
- P7 port rules and the nmap port policy.
- Isolation:
  - in-process engagement switching;
  - no inline scope inheritance;
  - copied scope rejected;
  - a pinned process keeps its scope after another process switches the
    shared pointer;
  - env-pinned parallel CLIs.
- CLI, script and MCP parity.

### Limitations
- **HTTPS path rules:** they cannot be enforced inside TLS tunnels, so
  browsers and katana are refused on path-restricted HTTPS hosts (CONNECT
  denied) rather than allowed.
- **Wordlist filtering:** external scanners can't be asked per request, so
  wordlist filtering is the enforcement. Scanner-side features that invent
  paths (ffuf `-e` extensions are covered; feroxbuster link extraction is
  disabled) are the residual risk.
- **Per-target rate limits:** cross-process for external scanners (via the
  shared lease budget plus the cap), but **per process** for native requests.
  The engagement budget remains cross-process.
- **Port-range scans** on port-restricted targets are refused unless allowed
  ports are named; rustscan and masscan are refused there.
- **Host-only exclusions** don't cover subdomains of the excluded host (e.g.
  `x.admin.example.com`). Use `*.admin.example.com` to exclude a subtree.
- **No platform importers** (HackerOne/Bugcrowd exports) yet; scopes are
  authored as YAML.
- **Behaviour changes for existing users:**
  - a long-running process (MCP server) no longer follows the shared
    "current engagement" pointer changed by another process; switch with
    `session_start` in that process;
  - bug-bounty `session_start` no longer inherits a scope set for a different
    engagement.

## P8 — Methodology & skill engine

### Delivered

**Core module:** `methodology.py` provides `methodology_list`, `show`, `next`,
`status` and `mark`. They are exposed through MCP, `ctf-recon methodology …`
(plus `validate`) and `scripts/methodology/`.

**Content (`methodology/`):**
- `catalog.yaml` with a source registry recording current versions.
- `schemas/skill.schema.json`.
- 15 CTF skills covering: initial-recon (2), network (7), web (2),
  active-directory, linux, windows and privilege-enumeration.
- 10 bug-bounty skills covering: reconnaissance (2), web (2), api,
  authentication, authorization, business-logic, input-validation and
  reporting.
- 4 level-3 reference documents.
- 9 decision trees.

**Skill format:** YAML frontmatter covering every field the spec requires
(ID, name, description, modes, prerequisites, target type, scope
requirements, MCP tools, follow-ups, risk, sources with version, license and
attribution). The body has these sections:
- Objectives
- Enumeration steps
- Expected observations
- Evidence requirements
- False positives
- Reuse existing artifacts (architecture §6)
- Follow-up

Validation checks the schema (jsonschema), the 4 KB size budget, required
sections, catalog/id agreement, CTF/bug-bounty separation, the
enumeration-only tool allowlist (cross-checked against the live MCP tool list
in tests), follow-up ids, and tree `why` fields. It also detects missing,
uncatalogued and outdated skills (review interval exceeded, or a cited source
older than the registry's current version).

**Recommendations:** declarative conditions with no `eval`, evaluated against:
- the service inventory;
- the endpoint inventory;
- findings;
- the trace;
- the current mode and scope.

Each recommendation carries the evidence-based *why*, suggested calls filled
with real targets, and **existing artifacts** when the suggested tool has
already run against that target (re-run only if justified). It always
carries `executed: false` and `requires_decision: true`.

Bug-bounty mode without a scope offers only scope review; every other
relevant skill is reported as blocked (fail-closed). Out-of-scope targets are
excluded and listed separately.

**Progress:** stored in `sessions/<slug>/methodology/status.json` (flock'd,
with history). It is linked to findings (`methodology_refs`) and runs, traced
as `methodology_mark` ops, and surfaced in `trace_progress`/`trace_resume`.

**Context metrics:** methodology bytes served, per kind, are written to
`metrics.ndjson`, a first slice of architecture §11.

### Verified by tests (93)
- Parsing and validation, including deliberately broken skills: wrong mode,
  non-enumeration tool, missing sections, over-size, missing license, outdated
  review, outdated source, missing file, uncatalogued file.
- Mode-specific selection.
- Context recommendations: 445 → SMB, HTTP → technology and endpoint
  discovery, LDAP → AD, auth/ID/API endpoints → the matching checklists, and
  nothing recommended for absent services. Samba is not mistaken for Windows.
- Prerequisites, including manual items shown as *needs confirmation*.
- Decision-tree traversal: `next` edges, defaults, finding-dependent nodes,
  and a `why` on every branch.
- Scope awareness.
- Persistence across processes and across engagement switches, and resume.
- P4/P5 links.
- Progressive disclosure and metering.
- CLI, script and MCP parity.
- Content checks: the methodology contains no exploitation or brute-force
  tooling and no HTB/platform content.

### P8 limitations
- ASVS skills cite 4.0.3 chapters. A mapping to ASVS 5.0 has not been done
  (noted in the registry).
- Endpoint classification is heuristic (path patterns and parameters), so
  unusual auth/API naming can be missed. Skills can still be pulled manually
  with `methodology_show`.
- Status changes are explicit (`methodology_mark`). The engine only *hints*
  when a skill's tools have already run.
- **Architecture items still open (audit roadmap):**
  - a bug-bounty scope file with exclusions, URL and port scopes (§2);
  - `engagement_summary`/`engagement_resume` with a ≤ 4 KB checkpoint and hypotheses (§4/§8);
  - full metrics beyond methodology bytes (§11);
  - a SQLite FTS5 artifact index (§3);
  - an evidence hash chain and capsule integrity.

## P7 — Network & service enumeration

### Delivered
| Tool | Engine | Verified against |
|---|---|---|
| `smb_enum` | smbclient (`-L`, per-share `ls`), rpcclient (srvinfo/lsaquery/enumdomains/querydominfo), nmap approved SMB scripts, enum4linux-ng `-A` (optional) | **real Samba 4.25** (smbd + samba-dcerpcd, guest + denied share) |
| `ftp_enum` | stdlib ftplib (+FTP_TLS) | FTP emulator (vsFTPd banner, AUTH TLS, PASV/LIST) |
| `snmp_enum` | net-snmp snmpget / snmpwalk | **real net-snmp 5.9 snmpd** (v1/v2c community + v3 authPriv user) |
| `ssh_enum` | native banner + KEXINIT parse, ssh-keyscan, `ssh -v` with the `none` method | **real OpenSSH 10.6 sshd** (weak cipher/MAC configured) |
| `smtp_enum` | stdlib smtplib (STARTTLS / implicit TLS) | SMTP emulator (Exim banner, VRFY, STARTTLS, AUTH) |
| `ldap_enum` | native LDAPv3/BER client (`tools/services/ber.py`), LDAPS + StartTLS | LDAP emulator (AD-like RootDSE, StartTLS, bind, directory) |
| `rdp_enum` | native X.224 / RDP_NEG probes + TLS certificate; nmap rdp scripts optional | RDP emulators (NLA-required; legacy with expired cert) |
| `service_inventory` | `service_inventory.py` (nmap XML/text ingestion, recommendations, chain) | real nmap `-sV` scan of the lab |
| `cve_enrich` | NVD CVE API 2.0 (`virtualMatchString` / keyword), local cache | fixture fetcher in tests; **one live NVD query validated** (OpenSSH 8.2p1 → 36 CPE-range matches) |

Interfaces: MCP tools, `ctf-recon smb-enum|ftp-enum|snmp-enum|ssh-enum|smtp-enum|ldap-enum|rdp-enum|service-inventory|cve-enrich`,
and `scripts/services/*.py` (thin wrappers over the same core).

### Execution logic
nmap scans now always emit XML. Open services go into the service inventory,
linked to the scan's run id, and scan output carries `recommendations`, for
example TCP 445 → `smb_enum`, TCP 21 → `ftp_enum`, UDP 161 → `snmp_enum`
(the SNMP recommendation requires a supplied community). Nothing runs
automatically. Verified: after a scan the trace contains no enumeration
events until one is explicitly called. `trace_resume` lists pending
recommendations as suggestions.

### Security policy (verified by tests)
- Scope and the CNAME boundary are checked before every connection. All 7
  enumerators were denied against an out-of-scope host, and the out-of-scope
  lab server received 0 connections. Bugbounty mode without a scope fails
  closed.
- nmap scripts are allowlisted centrally (`config.NMAP_APPROVED_SCRIPTS`).
  smb-brute, the vuln scripts and `smb-enum-shares` (which writes a test file)
  are refused, including through `nmap_scan` in bugbounty mode.
- Read-only behaviour, checked against the lab logs:
  - SMB runs only `ls` and never tests write access.
  - SMTP sends only EHLO, STARTTLS and QUIT.
  - FTP lists directories only with `list_files`, and never sends STOR, DELE
    or RETR.
  - SNMP never issues a SET and never guesses communities; without a supplied
    community it does v3 engine discovery only.
  - LDAP searches only with `authorized_search`, with a size limit and
    sensitive attributes redacted.
- Credentials are only ever explicitly supplied:
  - SMB credentials go through a 0600 authfile that is deleted afterwards.
  - FTP and LDAP credentials are sent over TLS only, unless explicitly
    overridden.
  - Every supplied secret is redacted from command evidence, trace, findings,
    tool output and `logs/activity.ndjson`. Tests checked SMB, FTP, LDAP,
    SNMP community and SNMPv3 passphrases.
- External binaries run through `runner.py` with a lease on the shared rate
  budget. nmap gets `--max-rate`, and now so do `nmap_scan` and masscan, which
  previously ignored the budget.

### Evidence & correlation
- Complete command output and sanitized protocol transcripts are stored as
  immutable evidence; raw files are unchanged by re-runs or reclassification.
- Every relevant result creates or merges a *candidate* observation with a
  stable deduplication key. Nothing is auto-verified, and CVE matches are
  labelled UNVERIFIED with severity "unknown".
- Each enumeration's trace event has the originating Nmap scan as
  `parent_run_id`, so `trace_replay(run_id=<scan>)` shows the follow-ups.
  `service_inventory show` returns the chain: scan → enumerations →
  observations → CVE references.

### Fixes made along the way
- The runner now gives subprocesses stdin=`/dev/null`. Previously they
  inherited stdin, which for the MCP server is the protocol pipe. smbd in
  foreground mode exits when that pipe hits EOF.
- The lab daemons run in their own process groups. sshd signals its whole
  process group on shutdown, which used to kill the test runner.

### P7 limitations
- **Not installed and untested:** enum4linux-ng (integration written; it
  ignores non-standard ports and takes `-p password` on argv, which is
  redacted in records but visible in `ps` while it runs), ldapsearch and
  xfreerdp (not needed: native clients are used).
- **Emulated, not real daemons:** FTP, SMTP, LDAP and RDP were tested against
  protocol emulators, not vsftpd, Postfix/Exim, OpenLDAP/AD or Windows RDP.
  The parsers follow the RFCs and MS-RDPBCGR, but real-server quirks (multi-
  line FTP banners, AD paged results, CredSSP-only servers) are not covered.
- **UDP scanning** needs root, so the UDP 161 → snmp_enum path was tested by
  ingesting a recorded scan. snmpwalk has no rate flag; walks are bounded by
  subtree (`walk=standard`), `max_rows` and timeouts.
- **Auth-method discovery** uses OpenSSH's `none` method with a fixed probe
  username, so it may differ for per-user `Match` blocks.
- **CVE enrichment** is version matching only. Distro backports produce false
  positives, so results are always candidates. A keyword search (no CPE) has
  low confidence. NVD rate limits apply (no API key support yet).
- Mixed-protocol emulator ports produce noise when nmap `-sV` probes them. Lab
  only.

## P6 close-out — what changed

### 1. Screenshot scope enforcement (every browser request)
- New `tools/scope_proxy.py`: a local forward proxy that applies
  `webcore.full_gate` (current scope + CNAME boundary) to **every** request:
  plain HTTP per request, HTTPS/WSS per CONNECT tunnel. Out of scope means a
  403 response, and the host is never contacted. Every decision is logged and
  the log is stored as `proxy_log` evidence.
- Firefox gets a throwaway profile (`user.js`) that sends all traffic through
  the proxy, including loopback (`allow_hijacking_localhost`, empty
  `no_proxies_on`). DNS prefetch, speculative connects, DoH, HTTP/3, WebRTC,
  service workers, updates, telemetry and safe-browsing are disabled.
  Chromium-family browsers get `--proxy-bypass-list=<-loopback>`,
  `--host-resolver-rules=MAP * ~NOTFOUND` (direct DNS impossible),
  `--disable-quic` and non-proxied WebRTC UDP disabled.
- Fail-closed: if the proxy never saw the target request, the image is
  discarded and `proxy_bypass_suspected` is reported.
- gowitness is excluded in bugbounty mode: it cannot remove Chrome's implicit
  loopback proxy bypass.
- **Verified (headless Firefox):** with an off-scope server on 127.0.0.2,
  pages that load off-scope CSS, scripts, images, iframes, `fetch`, XHR and JS
  navigation produced **0 requests** at the off-scope server. All attempts
  were logged as blocked, and in-scope subresources still loaded.
- katana now also crawls through the proxy, so its redirects and JS-discovered
  URLs are gated per request.

### 2. Engagement-wide rate budget across processes
- New `ratelimit.py` uses leases. Each external scanner run and each process's
  native client holds a lease, and leases never sum above `rate_limit`. State
  is shared through a flock'd JSON file in the engagement dir. Leases from
  dead processes or past their TTL are pruned.
- A released share cools down for 1 s before it can be re-granted.
  Measurement showed ffuf `-rate 8` spaces requests 0.124 s apart, which puts
  9 requests into a 1-second window. All traffic is therefore paced at 90% of
  its lease.
- feroxbuster's `--rate-limit` applies per directory, so it now gets
  `--scan-limit 1` to make the limit global. gobuster is limited with 1 thread
  and `--delay`.
- **Verified:** 3 concurrent ffuf processes and native + ffuf in one process,
  budget 8 req/s. The worst 1-second window seen by the target was 8 requests.

### 3. Real-binary integration audit

| Binary | Installed here | Real run against lab | Audit result / fixes |
|---|---|---|---|
| ffuf 2.1.0 | yes | **tested** | JSON output parsed; leased `-rate` honoured |
| gobuster 3.8.2 | yes | **tested** | note: `-d` is *delay* in 3.8, not depth (not used) |
| feroxbuster | no | **untested** | fixed `-x` (space-separated values); added `--scan-limit 1`; link extraction off, no redirect following |
| dirsearch | no | **untested** | added `-f` so extensions apply to every word (it otherwise only expands `%EXT%`) |
| katana | no | **untested** | now routed through scope proxy + rate lease; `-fs fqdn`; built-in crawler used when missing (tested) |
| gowitness | no | **untested** | proxied via `--chrome-proxy`; CTF-only; v3 + v2 syntax; Firefox/Chromium path tested instead |
| gau | no | **untested (by design)** | queries public archives only and cannot be exercised against a local target; output is scope-filtered |

Building these tools into a scratch directory was blocked by the session's
safety policy, so they were not installed. To run the real-binary tests,
install them yourself (Arch examples below) and re-run
`tests/test_p6_closeout.py`. The tests pick up any binary found on PATH.

```
sudo pacman -S feroxbuster dirsearch          # or: pipx install dirsearch
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/sensepost/gowitness@latest
go install github.com/lc/gau/v2/cmd/gau@latest
```

### 4. Artifact retrieval
- **Audit:** `artifact_search`, `artifact_list`, `artifact_read`,
  `artifact_metadata` and `asset_show` did not exist anywhere in the project.
- Implemented in `artifacts.py` (one core) and exposed via MCP,
  `ctf-recon artifact list|search|read|meta|show` and `scripts/artifacts/`.
  It reuses the existing P4 layout. A small `raw/_index.ndjson` index is
  reconciled on every call, so evidence written by other processes, or before
  this module existed, is included.
- Reads are selective and paginated (chars ≤ 20 000 per call, line windows,
  grep). Search returns IDs, field paths and snippets only. `asset_show` never
  returns bytes. Everything returned is sanitized.

### 5. Large raw output never auto-loaded into context
- The runner no longer truncates at 20 000 characters. The **complete**
  output is stored as evidence (the old truncation meant evidence was
  incomplete).
- `trace.finalize_tool`, which every tool passes through, compacts the
  response: stdout/stderr over 6 000 characters become a head + tail preview
  plus `context_compacted {total_chars, evidence_id}`, and lists over 100
  items are cut to 50 with a pointer. Without an engagement, the full text is
  written to `output/untracked-output/` so nothing is lost.
- The MCP `trace_list` now defaults to `limit=50`.

### Bugs found and fixed during close-out
- **P4:** `store_evidence_file` gave a `.json` blob (for example ffuf's
  results file) the same name as its metadata sidecar, so the sidecar was
  never written. Blobs are now stored as `ev-<id>.raw.json`. Records stored
  before the fix stay unreadable through artifact tools and are skipped by
  the index.
- **Rate:** the handover between consecutive scanners and ffuf's own pacing
  jitter could exceed the budget by one request per second. Fixed with the
  cooldown and pacing margin.

## Remaining limitations
- **HTTPS granularity:** for HTTPS/WSS the proxy sees the CONNECT host, not
  individual paths, which is enough for host-based scope. Rate accounting
  counts one token per tunnel, so many requests multiplexed in one TLS tunnel
  are under-counted for screenshots. katana is limited by its own leased
  `-rl`.
- WebSocket upgrades over plain `ws://` are relayed after the gate but are
  not covered by a test.
- **Lease scheduling:** leases serialize scanners at full budget. There is no
  fair-share splitting, so a long scan delays the next one. Waiting is bounded
  by the tool timeout, then the scan is denied with `rate_budget`. Budgets
  below 1 req/s are refused for external scanners.
- gau traffic goes to third-party archives, not the target, so it is not
  counted against the target budget.
- Artifact reads are not written to the P5 trace (read-only, like
  `trace_list`). `artifact_search` is a linear scan, which is fine up to a few
  thousand artifacts.
- Artifact tools always return sanitized data. Raw credentials stay local and
  are only used by `http_repeat(include_credentials=True)`.
- Brave headless hangs in this environment. Firefox is used before Brave, and
  the next engine is tried automatically.
- The CNAME boundary is tested with an injected resolver, not live DNS.
