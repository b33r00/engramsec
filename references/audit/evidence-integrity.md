# Step 6 — audit, reference study & design (2026-12-01)

## Audit — existing integrity mechanisms (reused, not duplicated)
- **evidence.py:** `raw/ev-<sha16>.json` is content-addressed. `sha256` is the canonical payload hash (JSON records) or the blob bytes hash (`store_evidence_file`).
  - Step 4 added verification on re-store and quarantine to `raw/tampered/` (with `incidents.ndjson`).
  - The payload hash does **not** cover sidecar metadata (`created_at`, `tool`, `target`, `kind`).
- **artifact_index.py (Step 4):**
  - `sha256_file` (streaming) and `verify_record` / `verify_evidence` (payload or blob hash, cached by `(mtime, size)`);
  - an `integrity` table of modified/removed events seen during sync, which is not chained;
  - `artifact_read` refuses modified evidence.
- **trace.py (P5):** append-only NDJSON with a monotonic `seq` and a per-event `output_sha256`, but no chaining.
- **Capsules (`evidence.make_capsule`):** sanitized command plus evidence summaries, including each evidence's payload sha. Missing:
  - an engagement id;
  - a file-level evidence hash;
  - a capsule integrity hash;
  - evidence verification before building (a capsule could be built from modified evidence);
  - the capsule id is sha1(finding + time).
- **Findings** are mutable records with an append-only `classification_history`. Nothing detects an out-of-band edit.
- **Metrics:** an `integrity` event already reserved (op, bytes, seconds).

## Reference study (ideas only; nothing copied)
- **pentest-skills `hooks/pentest-evidence-capture.py` (MIT):**
  - a hash-chained `chain.jsonl` entry per captured tool call;
  - the lock covers read-tail plus append, so concurrent writers never chain onto the same predecessor;
  - redaction before hashing.
- **pentest-ai `engine/capsule.py` (MIT):**
  - `capsule_integrity` = SHA-256 over the canonical capsule with its own integrity field removed;
  - explicitly drift detection, not authenticity; replay is the trust mechanism.
- **pentest-ai `engine/receipt.py` (MIT):** a frozen, versioned evidence/verdict object.
- **claude-active-directory `memory/audit_log.py` (MIT):** an append-only JSONL audit log.

## Design
- **Files:** `sessions/<slug>/integrity/` holds:
  - `manifest.jsonl`, the append-only hash chain;
  - `manifest.lock`, `state.json` (incremental-verification cache);
  - the directories `anchors/`, `reports/`, `incidents/`, `exports/` and `torn/`.
- **Event format:** canonical JSON (sorted keys, compact separators, UTF-8, no ASCII escaping).
  - `event_hash` = SHA-256 of the canonical event without `event_hash`; `prev_hash` = previous `event_hash`, or `"GENESIS"`.
  - Fields: v, seq, event, engagement, artifact_id, relative_path, content_sha256, file_size, ts, meta, prev_hash, event_hash.
- **Events:**
  - `evidence_created`, `blob_created`, `evidence_adopted` (pre-Step-6 files);
  - `finding_saved`, `capsule_created`, `checkpoint`, `trace_snapshot`, `export`, `anchor_exported`;
  - `tamper_detected`, `tamper_quarantined`, `recovery`.
- **File hashing:** the **file** SHA-256 (streaming) is recorded, so metadata edits are detected too. The payload hash (content addressing) stays as a second, independent check.
- **Verification:** `evidence_verify` checks chain continuity, every event hash, the engagement field of every event, file hashes against the latest event per path, removed and unrecorded files, capsules, finding references and trace-prefix snapshots, and compares against an anchor if one is given.
  - It is incremental by default (cached by stat); `full=True` re-hashes everything.
- **Torn final record:** the fragment is preserved in `torn/` and a `recovery` event is appended. Valid history is never rewritten.
- **Broken records in the middle of the chain** are reported, never repaired.
