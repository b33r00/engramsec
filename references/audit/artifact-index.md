# Step 4 — audit, reference study & implementation plan (2026-12-01)

## Audit of the existing code
- **SQLite FTS5:** available (SQLite 3.54.1; bm25, snippet, contentless tables with `contentless_delete`).
- **`artifacts.py` (P6 close-out):**
  - `raw/_index.ndjson` is a metadata cache reconciled against `raw/` on every call.
  - list, search, read, metadata and asset_show are all sanitized.
  - **Search reads every evidence file on every query** (linear, O(total bytes)).
  - Search has no target, date, finding, service, endpoint or scope filters, and no ranking.
- **Evidence (P4):**
  - `raw/ev-<sha16>.json` is content-addressed. `sha256` hashes the canonical payload, or the bytes for blobs (`ev-*.raw.json`, png, …).
  - Findings live in `findings/fnd-*.json` with `evidence_ids`, `run_refs`, `endpoint_refs` and `methodology_refs`; capsules in `findings/capsules/`.
- **Trace (P5):** `trace.ndjson` holds `evidence_refs`, `finding_refs` and `parent_run_id` (provenance edges).
- **P6:** `web_inventory.json` holds services, endpoints (with `evidence_refs`, `run_refs`, `finding_refs`) and the scan cache `runs{cache_key: summary}`.
  - **The cache key = sha(tool, target, args)**, without scope hash, tool version, mode or wordlist hash.
- **P7:** `service_inventory.json` holds a service record per host:port/proto with its enumerations (tool, run_id, summary, evidence_refs, finding ids). **There is no reuse cache;** every call re-probes.
- **Step 2 and Step 3:**
  - `engagement_resume` reads artifact metadata via `artifacts._index`.
  - The metrics events `artifact_read`, `artifact_search`, `artifact_index` and `scan_cache` already exist and will be reused.

## Reference study (read-only, ideas only; no code copied)
- **pentest-ai `engine/cache.py` (MIT):**
  - A SQLite tool-result cache with per-category TTLs; exploitation tools are never cached.
  - **Pitfall avoided:** it is shared across engagements and the key ignores scope and authorization. Ours is per-engagement, with the scope hash and mode in the fingerprint.
- **pentest-ai `engine/findings_db.py` (MIT):** SQLite is the authoritative store there. Ours stays derived and rebuildable; the filesystem remains authoritative.
- **autopentest-ai `server/knowledge_graph.py` (no license, ideas only):**
  - An entity graph with typed edges and a BFS reachability query.
  - Our relations come from existing refs (trace, findings, inventories), so there is no second, hand-maintained graph.
- **web-pentest-sample `testcase.py` (MIT):** a SQLite progress DB with filterable listing. Concept only.
- **BoxPwnr and ai-security-arsenal:** no indexing or retrieval component relevant here.
- **"Pentest Kit":** not present in the downloaded snapshot.

## Plan
1. **`artifact_index.py`:** `sessions/<slug>/state/artifact_index.sqlite` (WAL, busy_timeout, transactions).
   - **Tables:**
     - `artifacts`: metadata only (id, name, type, kind, tool, target, host, scope_status, created_at, rel path, size, file sha256, mtime, summary).
     - `relations(src, rel, dst)`.
     - A **contentless** FTS5 table `fts(title, body)`. No raw evidence is duplicated into SQLite: snippets are produced at query time from the file for the returned page only, then redacted.
   - **Documents indexed:** evidence records and blobs, findings, hypotheses, P6 endpoints and vhosts, P7 services and enumerations, methodology status.
   - **Searchable text** is extracted from the artifact, sanitized and secret-redacted before tokenizing, and bounded per document.
2. **Incremental sync:**
   - Hooks on evidence store, finding save and hypothesis save, plus a cheap `(mtime, size)` reconcile before each query.
   - SHA-256 is recomputed only when those change. Changed → reindexed with an integrity warning; removed → deleted.
   - `artifact_reindex(full)` rebuilds from the filesystem. A corrupt or missing DB is quarantined and rebuilt.
3. **Retrieval:**
   - `artifact_search` uses FTS (bm25 → relevance 0..1) with filters (target, type, tool, finding, service, endpoint, date range, scope_status) and pagination. Regex mode keeps the old linear scan.
   - `artifact_list` is served from the index.
   - `artifact_read` gains section and line ranges, verifies integrity before serving, and refuses path traversal and symlinks.
   - `artifact_metadata` adds index info and relations.
   - New: `artifact_related`, `artifact_reindex` and the optional `artifact_search_history` (by query hash).
4. **`scan_cache.py`:** one reuse mechanism for P6 and P7.
   - **Fingerprint:** tool, implementation and binary version (path + size + mtime of the binary), target, proto, port, relevant args, wordlist sha256, scope sha256, mode and rate settings.
   - **Store:** `state/scan_cache.json` (flock).
   - **Rules:**
     - Only successful, complete runs are stored.
     - The scope gate runs before every lookup.
     - A hit requires the original evidence to still exist and be intact.
     - Entries have a max age, and `force=True` bypasses the cache.
     - Hits and misses are recorded in metrics; each hit is recorded as a trace op pointing to the original run.
   - P6 `inventory.cache_*` delegates to it; P7 hooks in through `services/core`.
5. **Interfaces:** MCP, `ctf-recon artifact search|list|read|meta|show|related|reindex|history`, and `scripts/artifacts/*`.
6. **Tests:** `tests/test_artifact_index.py`, covering every item in the Step 4 spec list.
