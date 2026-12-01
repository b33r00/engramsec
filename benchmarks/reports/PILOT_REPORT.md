# Pilot report — Step 7 context efficiency, real interactive validation, Step 8 stabilization

> **Published edition.** The raw local validation artifacts cited here are kept out of the repository: real-session transcripts and usage JSON, `/context` snapshots, the engagement integrity reports and the global skill inventory. They contain machine-specific paths and personal environment data. The aggregate figures are reproduced in this document.

_Updated 2026-12-01. No API usage, no headless sessions. The harness and scripts make **0 model calls**; the only model use planned is your one ordinary interactive session._

Sources:
- `../results/context_efficiency.{md,json}`: deterministic harness.
- `../results/global_skill_inventory.{md,json}`: global skill audit.
- `../validation/REAL_SESSION_WORKFLOW.md`: the prepared real session.

## 1. Defects fixed

**Defect: evidence payload keys collided with record metadata.** Found by the harness, fixed now.
- `tools/web.py`: the `web_dir_scan` `web_results` payload used `"tool"` for the engine. It is now `"engine"`.
- `tools/web_surface.py`: the screenshot `proxy_log` payload used `"target"`. It is now `"final_url"`.
- **Why it mattered:** the payload key overwrote the record's `tool`/`target` metadata. The content-address verifier excludes those keys, so genuine evidence verified as `modified`. That caused false `integrity: tampered` results, `artifact_read` refusing the normalized results, and a scan cache that invalidated its own entry, so every repeat re-sent the whole wordlist.

**Defence in depth, in `evidence.py`.**
- New `RESERVED_RECORD_KEYS` constant, shared with the verifier: a test asserts it equals `artifact_index._EV_META`.
- New `_safe_payload()`: any future colliding payload key is stored as `payload_<key>` instead of clobbering metadata.
- Payloads without collisions are byte-identical, so existing evidence ids are unchanged.

**Audit.** Every production `store_evidence`/`store_json` call site was checked: cve, jwt, http, gau, http_request_import, http_diff, the service command/probe stores, and verify reruns. Only the two above collided. The static audit is now a regression test that parses every production call site.

**Legacy data.** No existing engagement under `sessions/` contains affected evidence, so no migration is needed.

## 2. Tests

New suite `tests/test_evidence_field_collisions.py` (registered in `run_all.py`): **22 passed, 0 failed, 0 skipped**. Real lab, real ffuf, real headless Firefox. It proves that:
- newly stored `web_dir_scan` evidence verifies, and `evidence_verify(full)` reports `ok`;
- `artifact_read` serves the normalized results;
- an identical repeat is a **cache hit that sends 0 requests**, and duplicate scans avoided is metered;
- screenshot `proxy_log` and image sidecars verify, `artifact_read` serves the proxy log, and nothing is moved to `raw/tampered`;
- the reserved-key guard preserves the payload values and dedups identical payloads;
- the static audit finds no reserved keys in payload literals.

Relevant existing suites, run individually (the full 1,255-assertion regression was not re-run):

| Suite | Pass | Fail | Skip |
|---|---|---|---|
| test_p4_evidence | 21 | 0 | 0 |
| test_p5_trace | 22 | 0 | 0 |
| test_p5_replay | 17 | 0 | 0 |
| test_p6_web | 154 | 0 | 0 |
| test_p6_closeout | 78 | 0 | 5 (binaries not installed, as before) |
| test_artifact_index | 116 | 0 | 0 |
| test_evidence_integrity | 89 | 0 | 0 |
| test_evidence_field_collisions (new) | 22 | 0 | 0 |

## 3. Context efficiency after the fix

| Scenario | Naive | Optimized | Saved | Est. tokens naive → optimized |
|---|---|---|---|---|
| A — CTF service recon | 215 KB | 49 KB | 77% | ~54k → ~12k |
| B — Web enumeration + follow-up | 282 KB | 42 KB | 85% | ~71k → ~10k |
| C — Fresh-session resume | 368 KB | 19 KB | 95% | ~92k → ~5k |

B's and C's naive totals are lower than in the first run. The broken cache had created extra raw evidence on every repeat, inflating the naive side.

**Artifact reuse after the fix:**

| Measure | Before fix | After fix |
|---|---|---|
| B follow-up: requests sent to the target | 161 | **0** |
| C resumed session: requests sent to the target | 161 | **0** |
| Scan-cache hit rate, B / C | 0% / 0% | 50% / 57% |
| Duplicate scans avoided, B / C | 0 / 0 | 3 / 4 |
| Web engagement integrity | 3 false `modified` | `ok` |

- **Retrieval:** one search plus one grep-scoped read (0.9–1.0 KB) per question. The naive arm would make 20–25 unnecessary full reads.
- **Skills:** one skill (2.8–3.3 KB) instead of 20.7 KB.
- **Methodology:** one item (≤4 KB) instead of 106 KB.
- **Resume:** 7.0 KB instead of 42 KB (replaying the optimized session) or 282 KB (replaying a naive one).
- **Scope:** 0 contacts with the out-of-scope server.

## 4. Global skill inventory (detail: `global_skill_inventory.md`)

**What is installed.** 866 user skills: 846 symlinks into `~/.agents/skills`, 19 into the deepthink pack, and 1 directory. On top of that, the enabled `pentest` plugin adds 164 skills, 15 agents and 5 commands.

**Resident cost.**
- The listing is eager: names only for the user skills, as observed in this session. That is **36.7 KB, ≈9k tokens (estimated)**, on every request. With descriptions it would be 153.6 KB.
- Bodies (8.4 MB) are lazy.
- For comparison, pentest-mcp's own resident guidance is 6.3 KB.
- Actual figure: existing transcripts show single-request sessions starting at ~37k input tokens, all components combined.

**Relevance (heuristic).**
- 82 skills (9%) fit pentest-mcp's read-only workflow.
- 91 skills (11%) are offensive actions the project's hard rules forbid, as are the `pentest` plugin's exploit, injection and evasion agents.
- 693 (80%) are defensive, forensics, GRC or cloud.

**Proposed isolation (nothing applied).**
1. A separate `CLAUDE_CONFIG_DIR=~/.claude-pentest` for engagements, using the same subscription login. `~/.claude` is untouched; revert by not setting the variable.
2. A project-scoped `enabledPlugins` override for the pentest plugin.
3. A global symlink swap with a manifest, which is reversible.

Recommended: option 1. Its effect should be confirmed with `/context` in one isolated session.

## 5. Real Claude session (pending — your run)

**Prepared.** `../validation/REAL_SESSION_WORKFLOW.md`: 4 prompts across 2 sessions (initialize, HTTP discovery and directory scan, investigation from stored results, reuse check plus finding plus evidence verify plus checkpoint, then a fresh-session resume). It includes local `/context` snapshots and zero-cost collection scripts.

**Blocking pre-flight issue found.**
- Two pentest-mcp server processes started on Nov 30 are still attached to open Claude Code sessions. They serve the pre-Step-1 tool set: `htb_*`, `writeup_*`, and none of `artifact_*`, `skill_*` or `engagement_resume`.
- The current `server.py`, checked over stdio, exposes all 89 tools.
- **Claude Code must be restarted before the validation**, otherwise the session measures an outdated server.

**Actual usage figures:** none yet. They will be reported from `transcript_usage.py` (API-reported tokens) separately from the byte-based estimates above.

## 6. Remaining limitations

- **The naive arm is modelled, not observed.** Real Claude would partly mitigate it through auto-compaction and `head`/`grep`, so the percentages are an upper bound for an undisciplined agent.
- **Token estimates use 4 B/token.** Actual tokens come only from transcripts.
- **Lab outputs are small** (57–96 KB raw), so the benefit on real targets is not measured.
- **Not yet verified in this CLI version:** that `CLAUDE_CONFIG_DIR` relocates credentials and `.claude.json`, and the per-component attribution of the ~37k-token baseline. Both are covered by `/context` in the workflow.
- **Classification and coverage.** The skill-relevance split is a keyword heuristic. The full regression suite was not re-run, only the 8 suites touching the changed code paths.

---

## 7. Real interactive validation — results (Step 7 workflow, run 2026-12-01)

Engagement `val-web-1`, CTF mode, target `127.0.0.1`, local web lab on port 42131. Two ordinary interactive Claude Code sessions, no headless runs, and 0 model calls by any script. The four measurement sources are kept apart; see `../results/context_efficiency.md` § Step 8.

| Result | Value | Source |
|---|---|---|
| Session 1 model requests / peak context | **18 / 83,005 tokens** | API-reported (transcript) |
| Session 2 model requests / peak context | **4 / 62,182 tokens** | API-reported (transcript) |
| Duplicate scan avoided through the cache | **1** (`web_dir_scan` repeat) | local metrics events |
| New HTTP requests on the cached repeat | **0** | local metrics / trace |
| Fresh-session resume | **successful** (`engagement_resume`, 1 call, 3,947 B) | transcript + metrics |
| Full integrity verification (Step 7, 13:40 UTC+2) | **7/7 evidence files verified, 23 chain events, 0 issues** | `real_session_integrity.json` |

### Defects found by the real session, and Step 8 fixes

1. **CTF scope attribution.** Evidence and inventory said `unscoped`, and the resume reported a false "SCOPE CHANGED" with a stored hash and a null current hash.
   - *Cause:* the CTF scope pinned by `session_start` (`127.0.0.1/32`) lived only in the memory of that process. Any other process (session 2, or a CLI `integrity`/`metrics` run that writes an auto-checkpoint) saw no scope, which gave hash `null`. Separately, `Config.scope_check` returned `unscoped` for every CTF target.
   - *Fix:* `scope.active_policy` falls back to the engagement's persisted `state.json` scope, in **CTF only**. In CTF, a target matching the effective scope is labelled `in_scope`. CTF enforcement is unchanged: there are still no path, port or rate restrictions, other hosts remain allowed as `unscoped`, and scope-file exclusions still win. Bug bounty never reads stored state, so a fresh process without a re-applied scope still fails closed.
2. **Wordlist comments requested as paths.**
   - *Cause:* in `dir` mode the raw wordlist file was handed to the scanner. ffuf requested `/# Minimal bundled…`, plus the `.zip` and `.bak` variants of the comment. The `#` begins a URL fragment, so the server answered for `/` (200, 571 B).
   - *Fix:* any wordlist containing comments or blank lines is now sanitized before use (any engine), comment detection also covers indented `#`, and ffuf additionally receives `-ic`.
   - *`MVvocxXa`*, reproduced against the local lab: with `-ac`, ffuf 2.1.0 sometimes reports one of its random auto-calibration strings as the *input label* of a real result (seen in the lab as `.htaccessiCIcuRUK` and `adminyAbcUFBo`). It still happens with `-ic`. The `url` field is always the request that was really sent. pentest-mcp's parser keys on `url`, so the label never became a discovery. It only appears in the ffuf `-s` stdout evidence.
   - *Count mismatch:* 7 raw rows = 4 real hits + 3 comment URLs. The three comment URLs normalized to `/`, so after dedup 5 discoveries were kept: `/`, `/admin`, `/backup.zip`, `/robots.txt`, `/sitemap.xml`. 2 were sensitive (`/admin`, `/backup.zip`). Nothing was baseline- or wildcard-filtered.
3. **Duplicate findings for `/backup.zip`** (`fnd-4a34cef77039` from the scanner, `fnd-bbb420cd0c34` from a manual add).
   - *Cause:* the scanner key is `web_dir_scan|origin|/backup.zip|sensitive`. A manual add fell back to `tool|full-url|title`, so different titles meant different findings.
   - *Fix:* a stable resource identity, (origin, normalized path, finding type). `finding_add` gains an optional `finding_type`. When the type is unknown, the tool stands in for it, so an untyped report only merges with one from the same tool. A different issue on the same path (another tool, or a different type) stays separate.
   - *How merges work:* evidence ids are unioned. The other report's title and notes are kept under `merged_reports`, and a `merged_report` history entry is appended. Nothing is overwritten. Legacy (pre-Step-8) records are matched by deriving their identity from the stored key or target. Site-root findings keep title identity, so they don't over-merge.
4. **Metrics.**
   - `skills.unnecessary` was a point-in-time misclassification and is now outcome-based (0 for val-web-1).
   - `skill_loading_overhead_bytes` only ever counted methodology bytes. The new `native_skill_context_bytes` reports the native skill bytes.
   - The full raw retrieval (213 B) and zero methodology loads are appropriate.
   - The 47,789 vs 48,956 B difference reconciles exactly (envelope + escaping). Details in `context_efficiency.md`.
5. **Test isolation (found during Step 8 verification).**
   - `tests/test_local_first.py` tests [3], [4] and [6] ran `scan_quick 127.0.0.1` and DNS lookups of `localhost` against whichever real engagement `sessions/_current.json` named. That suite was part of the earlier 1,255-pass baseline, so earlier full runs also wrote into the engagement the pointer named.
   - During this verification it appended 4 executions (trace seq 8–11) and 8 chain events (seq 24–31) to `val-web-1`.
   - *Fix:* the suite now uses a throwaway store. `run_all.py` gives every suite a temporary `PENTEST_MCP_SESSIONS_DIR` and **fails if any file under the real `sessions/` changes**.

### Data reconciliation for `val-web-1` (described, NOT applied)

- **Duplicate finding.** `fnd-bbb420cd0c34` and `fnd-4a34cef77039` now resolve to the same resource, so new reports merge into `fnd-4a34cef77039` (the lowest seq). The two existing records were left untouched. Optional reconciliation: `finding_update(fnd-4a34cef77039, add_evidence_ids=[ev-5337c540e7d36b1f, ev-208198a867e980a1])`, then mark `fnd-bbb420cd0c34` `lead_priority=dead_end` with a note "duplicate of fnd-4a34cef77039". Both steps are chain-recorded and remove nothing.
- **Recorded scope transition.** Because of the old bug, the checkpoint stored hash `null`. The first checkpoint after the fix records `scope_changed null → e7377070…` (unacknowledged). The next `engagement_resume` will present it once. That is the honest record of the earlier null; acknowledge it with `checkpoint_create(acknowledge_scope_change=True)`.
- **Stray test records.** Trace seq 8–11 and chain seq 24–31 (13:18 UTC) are test-suite `scan_quick`/`dns_*` runs against 127.0.0.1/localhost, not part of the validation. They are integrity-valid and were left in place (evidence is append-only). The Step 7 validation state is the unaltered chain prefix: seq 23 `event_hash 43a34445…` still matches `real_session_integrity.json`. Report them as test noise, or archive the engagement and re-run the validation if a clean engagement is needed.

### Re-verification after Step 8

- `evidence_verify(full=True)` on `val-web-1`: **integrity ok, 15/15 files verified, 31 events, 0 issues** (`../results/step8_integrity_val-web-1.json`). The Step 7 prefix (seq 1–23) is unchanged, and seq 24–31 are the stray test records above.
- Targeted: `test_step8_stabilization.py` **57 passed, 0 failed, 0 skipped**. It uses the real local web lab and real ffuf, plus a genuine fresh-subprocess resume. Directly affected suites, all green: test_scope 177, test_engagement_state 80, test_phase3_dns 42, test_artifact_index 116, test_p4_evidence 21, test_metrics 67, test_native_skills 122 (+1 opt-in skip), test_p6_web 154, test_evidence_field_collisions 22.
- **Full regression (`tests/run_all.py`): 1334 passed, 0 failed, 6 skipped. The real `sessions/` tree was untouched (guard).** The skips are unchanged: 5 uninstalled binaries, 1 opt-in live model check. Previous baseline: 1255.
- Also fixed: `test_evidence_field_collisions.py` printed no `PASS=` line, so `run_all.py` scored it as a failure. It had never been run under `run_all.py` in Step 7.

### Remaining limitations

- **Integrity is not authenticity.** No independent external anchor was configured (`anchor: null`), so a full chain rebuild by someone with write access would not be detectable. Use `evidence_anchor(out_path=…)` and store the head outside the engagement.
- **`/.git/HEAD` was not discovered:** `web-small.txt` has `.git`, but the lab answers only `/.git/HEAD`; `/.git` itself is 404 and the scan ran without recursion, so the file was never requested. That is wordlist/strategy coverage, not a scanner fault (a `.git/HEAD` entry or a targeted check would find it).
- **`/config.php.bak` is not in the stored evidence:** with `-e .zip,.bak` the request was `config.bak`, not `config.php.bak`, and `config.php` is not an entry.
- **`/backup.zip` remains an unverified candidate** (200, `application/zip`, 43 B; body not captured). No download was made, per instructions.
- **No new interactive benchmark was run.** The Step 8 changes do not alter the measured context path in a way that invalidates it: the same tools are called, `finding_add` gains one optional parameter, and the description length is the same.
