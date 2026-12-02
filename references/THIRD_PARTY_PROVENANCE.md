# Third-Party Provenance Register

_Audit date: 2026-11-30 · Auditor: Claude Code (read-only inspection; nothing installed or executed)_

**Location of the inspected snapshots:** `integralni-atnezn/nezd at/upstream/<repo>`.
The `references/upstream/` path named in the audit request does not exist, so
the snapshots were audited in place and not moved.

**Commit hashes:** none of the 11 snapshots contains a `.git` directory, so no
commit hash can be read from local data. Every hash below is recorded as
**UNAVAILABLE**. The "snapshot date" is the newest file mtime, which is the
download date, not an upstream commit date.

**Status:** no code or documentation from any repository has been copied
into the project. The "Proposed reuse" column describes intent only.
Before any adaptation, re-clone with git, record the real commit hash, and
store the actual LICENSE file next to the provenance entry.

| # | Repository | Upstream URL (from README/config) | Commit | Snapshot date | License (as found) | License file in snapshot |
|---|---|---|---|---|---|---|
| 1 | ai-security-arsenal | not stated | UNAVAILABLE | 2026-11-30 | **None.** The README "License" section is only a usage disclaimer, so the content is all rights reserved | no |
| 2 | ars0n-framework-v2 | not stated in README (Arson Security, LLC) | UNAVAILABLE | 2026-11-30 | **GPL-3.0** (README, "Copyright (C) 2025 Arson Security, LLC"); vendored Bootstrap is MIT | no (vendor only) |
| 3 | autopentest-ai | https://github.com/bhavsec/autopentest-ai | UNAVAILABLE | 2026-11-30 | **None found.** It bundles PortSwigger Academy-derived text (© PortSwigger) and OWASP WSTG copies (CC BY-SA 4.0) | no |
| 4 | BoxPwnr | https://github.com/0ca/BoxPwnr | UNAVAILABLE | 2026-11-30 | **None found** in the snapshot or `pyproject.toml`. One file notes a LangChain snippet (MIT) | no |
| 5 | claude-active-directory | https://github.com/Evaluris-Solutions/claude-active-directory | UNAVAILABLE | 2026-11-30 | **MIT** (README badge and "MIT — Copyright Evaluris Solutions") | **no** (README links a LICENSE that is missing) |
| 6 | claude-security-research-skill | https://github.com/rhysha/claude-security-research-skill | UNAVAILABLE | 2026-11-30 | **MIT** (README) | **no** |
| 7 | open-sesame | https://github.com/hassan-algo/open-sesame | UNAVAILABLE | 2026-11-30 | **MIT** (README) | **no** |
| 8 | pentest-ai | https://github.com/0xSteph/pentest-ai | UNAVAILABLE | 2026-11-30 | **MIT** (`pyproject.toml`: `license = {text = "MIT"}`, classifier) | **no** |
| 9 | pentest-skills | https://github.com/pcastagnaro/pentest-skills | UNAVAILABLE | 2026-11-30 | **MIT** (README) | **no** |
| 10 | webapp-testing-checklist | not stated | UNAVAILABLE | 2026-11-30 | **MIT** for SKILL.md and README; **CC BY-SA 4.0** for `references/` (derived from OWASP WSTG, © OWASP Foundation) | partial: `LICENSE-CONTENT.md` present, `LICENSE` (MIT) missing |
| 11 | web-pentest-sample | not stated | UNAVAILABLE | 2026-11-30 | **MIT** (README "License: MIT") | **no** |

## Reuse eligibility (based on the license as found)

| Class | Repositories | Allowed |
|---|---|---|
| Permissive (MIT), license file to be confirmed | claude-active-directory, claude-security-research-skill, open-sesame, pentest-ai, pentest-skills, web-pentest-sample, webapp-testing-checklist (SKILL.md and README) | Ideas: yes. Small adaptations: yes, **after** the upstream LICENSE is verified, with the copyright notice kept in THIRD_PARTY_NOTICES.md and in the file header. Preferred approach: independent reimplementation. |
| Copyleft share-alike content (CC BY-SA 4.0) | webapp-testing-checklist `references/`; OWASP WSTG / ASVS / API Top 10 upstream | Facts such as test IDs and titles may be cited. Any adapted text must be distributed under CC BY-SA 4.0 with attribution and kept in separately licensed methodology files, never mixed into code. |
| Strong copyleft (GPL-3.0) | ars0n-framework-v2 | **Ideas only. No code or text.** Copying would put our code under GPL-3.0. |
| No license (all rights reserved) | ai-security-arsenal, autopentest-ai, BoxPwnr | **Ideas only. No code or text.** |
| Third-party proprietary content found inside repos | PortSwigger Academy-derived KB (autopentest-ai), bug-bounty report collections (ars0n `server/knowledge-base/reports`), HTB/platform adapters (BoxPwnr) | **Never ingest.** This also covers the HTB rule: no HTB challenge content, flags, writeups or platform outputs. |

## Files examined (read-only)

- **ai-security-arsenal:** `README.md`, the `skills/*/SKILL.md` size inventory, `skills/api-security/schemas/finding.json`, and the `skills/network-pentest/` and `skills/api-security/` directory layout.
- **ars0n-framework-v2:** `README.md` (license and architecture), the top-level and `docker/` tree, the `scope/` directory listing, and the `server/` tree.
- **autopentest-ai:** `README.md`; `server/context_compression.py`, `endpoint_priority.py`, `knowledge_graph.py`, `server.py` (header and defs), `task_tree.py`, `tool_parsers.py`, `tool_verification.py`, `waf_evasion.py` (docstrings and definitions via AST); `knowledge-base/` layout and one PortSwigger file header.
- **BoxPwnr:** `README.md`, the `src/boxpwnr/` tree (solvers, platforms, core, replayer, prompts) and the platform list.
- **claude-active-directory:** `README.md`, `SKILL.md`; `tools/roe_checker.py`, `scope_checker.py`, `hunt.py`, `intel_engine.py`, `credential_store.py` (headers and defs); `memory/audit_log.py`, `hunt_journal.py`, `pattern_db.py`, `schemas.py`; `hooks/hooks.json`; `agent.py` and `brain.py` (imports only); `install.sh`.
- **claude-security-research-skill:** `README.md`, `SKILL.md`, and the sizes of `references/*.md` and `scripts/*.sh`.
- **open-sesame:** `README.md`, the `.claude/skills/{web,net}-pentest/` layout, SKILL.md sizes and `evals/evals.json` structure.
- **pentest-ai:** `pyproject.toml` (license); the `engine/` tree; `engine/scope.py`, `bounty/scope_import.py`, `capsule.py`, `findings_db.py`, `dedup.py`, `working_memory.py`, `playbook.py`, `playbook_conditions.py`, `verifier.py`, `receipt.py`, `hitl.py`, `cache.py`, `probe_budget.py` (docstrings and definitions via AST); the `mcp_server/` and `playbooks/builtin/` listings.
- **pentest-skills:** `README.md` (License section), the `skills/*/SKILL.md` inventory, `skills/engagement-kickoff/SKILL.md` (header), `schemas/scope-record.schema.json`, `schemas/asset-inventory.schema.json`, `hooks/pentest-scope-guardrail.py` (docstring and matching functions), `hooks/pentest-evidence-capture.py` (docstring and functions), `install.sh`.
- **webapp-testing-checklist:** `README.md` (License), `LICENSE-CONTENT.md`, `SKILL.md`, the `references/*.md` sizes plus `02-configuration-and-deployment.md`, `evals/scope-drift-check/` (prompt and graders) and the eval inventory.
- **web-pentest-sample:** `README.md`, `SKILL.md`, the `skill/scripts/*.py` inventory and `testcase.py` (template source).

## Proposed reuse (pending license verification; nothing copied yet)

| Our component | Inspiration (repo → path) | Mode |
|---|---|---|
| Bug-bounty scope file + import (core architecture §2) | pentest-skills → `schemas/scope-record.schema.json`, `hooks/pentest-scope-guardrail.py`; pentest-ai → `engine/bounty/scope_import.py` | Independent reimplementation. Concepts: typed assets, exclusions win, port constraint, time window, `redact` list. |
| Evidence hash chain (P4) | pentest-skills → `hooks/pentest-evidence-capture.py` | Independent reimplementation of the chain-of-custody concept |
| Capsule integrity + replay scope check (P4) | pentest-ai → `engine/capsule.py`, `engine/receipt.py` | Independent reimplementation |
| Decision-tree conditions (P8) | pentest-ai → `engine/playbook_conditions.py` | Independent reimplementation as a declarative YAML condition matcher with no `eval` |
| WSTG / API Top 10 / ASVS checklists (P8) | webapp-testing-checklist → `references/` | **Not reused.** Derived directly from the OWASP originals under CC BY-SA 4.0, with our own wording. |
| Skill format with triggers and "do not use" sections (P8) | pentest-skills SKILL.md frontmatter; claude-security-research-skill thin SKILL + references | Concept only |
| Deterministic skill evals (P8 tests) | webapp-testing-checklist → `evals/*/graders` | Concept only: graders become assertions in our test suite |
| Read-only AD enumeration checklist (P8 `ctf/active-directory`) | claude-active-directory → `skills/ad-recon` (read-only parts only) | Concept only. Spraying, roasting, coercion and relay are excluded. |


## Reuse log

| Date | Our component | Studied | Concepts used | Code or documentation incorporated |
|---|---|---|---|---|
| 2026-11-30 | `scope.py` (architecture step 1) | pentest-skills `hooks/pentest-scope-guardrail.py` (`split_host_port`, `host_matches_asset`, `url_matches_asset`, `_match_any`); pentest-ai `engine/scope.py` (`ScopeEnforcer`), `engine/bounty/scope_import.py` (`_norm`) | exclusions first; tri-state port handling (reworked as returned port restrictions); a name decision without DNS resolution; typed assets with a port. Pitfalls documented and avoided: string-prefix URL matching, implicit subdomain grants, apex matching for `*.`, DNS-based expansion, URL-to-host collapse, fnmatch globs | **None.** Independent implementation; study notes in `references/audit/scope-matching.md` |
| 2026-12-01 | `engagement.py` (architecture step 2) | autopentest-ai `server/context_compression.py` (no license, ideas only); pentest-ai `engine/working_memory.py` (`WorkingMemory`, `summary_for_llm`, `CoverageMatrix`); claude-active-directory `memory/hunt_journal.py` | engagement boundary enforced by the state object; compact structured state instead of raw history; tolerating corrupt state files. Differences: a hard byte budget with recorded omissions, a derived (never authoritative) checkpoint, hypotheses recoverable from the trace | **None.** Independent implementation; notes in `references/audit/state-resume.md` |
| 2026-12-01 | `metrics.py`, `output_flags.py` (architecture step 3) | autopentest-ai `server/tool_verification.py` (`_check_ffuf`, `_check_generic_issues`; no license, ideas only); pentest-ai `engine/probe_budget.py`, `engine/cache.py` (docstrings) | output-quality checks kept separate from parsing; empty or degenerate output treated as a signal. Differences: structural detectors instead of keyword grepping, review-only persisted flags (no auto-"fixed" commands), measured bytes vs. labelled token estimates | **None.** Independent implementation; notes in `references/audit/metrics-output-flags.md` |
| 2026-12-01 | `artifact_index.py`, `scan_cache.py` (architecture step 4) | pentest-ai `engine/cache.py`, `engine/findings_db.py` (MIT; docstrings and schema statements only); autopentest-ai `server/knowledge_graph.py` (no license, ideas only); web-pentest-sample `skill/scripts/testcase.py` (MIT, structure only) | a fingerprinted tool-result cache with TTL; typed relationships with a BFS walk. Differences: a per-engagement cache keyed on scope hash, mode, binary identity and credentials hash (theirs is global and scope-agnostic); a derived, rebuildable SQLite index instead of an authoritative DB; contentless FTS5; relations from existing refs. "Pentest Kit" is not present in the snapshot | **None.** Independent implementation; notes in `references/audit/artifact-index.md` |
| 2026-12-01 | `.claude/skills/*`, `CLAUDE.md`, `skills.py`, `methodology/native_skills.yaml` (architecture step 5) | open-sesame `.claude/skills/{web,net}-pentest/SKILL.md` (MIT; frontmatter and headings); webapp-testing-checklist `SKILL.md` (MIT; "load one reference per category", evals layout); pentest-skills `skills/*/SKILL.md` (MIT; "Triggers on…/Do NOT use for…" description pattern); ai-security-arsenal and web-pentest-sample (sizes only) | trigger-rich descriptions with exclusions; on-demand reference loading; behavioural evals. Differences: bodies of about 1.7 KB instead of 8–44 KB; methodology stays in the P8 engine (ids only); deterministic tests instead of LLM graders; skill loads metered. "Pentest Kit" is not present in the snapshot | **None.** Original wording; notes in `references/audit/native-skills.md` |
| 2026-12-01 | `evidence_integrity.py`, capsule v2 in `evidence.py` (architecture step 6) | pentest-skills `hooks/pentest-evidence-capture.py` (MIT; `chain_append`, `sha256` signatures and docstring); pentest-ai `engine/capsule.py` (`capsule_integrity`, `verify_capsule_integrity`) and `engine/receipt.py` (MIT; docstrings); claude-active-directory `memory/audit_log.py` (MIT; docstring) | a lock covering read-tail and append; an integrity hash over the canonical capsule minus its integrity field; framing as drift detection, not authenticity. Differences: file-level and payload hashes, canonical event hashing with seq and engagement, torn-record recovery, anchors, incremental verification, refusing to build capsules from compromised evidence | **None.** Independent implementation; notes in `references/audit/evidence-integrity.md` |
| 2026-12-02 | V2 skill integration batch 1: `validation.finding.finding-gate`, `validation.evidence.evidence-hygiene`, `reporting.finding.report-draft`, `web.input.injection-verification`, `web.ssrf.ssrf-verification` (+ one `references/*.md` each) | Pinned checkouts in `engramsec-research/sources` (`SOURCE_LOCK.tsv`): Claude-BugHunter @04abf749 `triage-validation`, `evidence-hygiene`, `report-writing`, `hunt-ssrf`, `hunt-xss`, `hunt-exceptional-conditions` (MIT/CC BY 4.0 unresolved, concepts only); pentest-skills @07769706 `poc-building`, `vuln-hunting`, `finding-writeup` (MIT); claude-active-directory @444b2a0c `finding-validation` (MIT) | layer-ordering control, primitive-vs-impact, retraction record, verdict mapping, minimal reproduction, three evidence data classes, proven-claims-only wording, actionable remediation, one-variable differential discipline, OOB-only SSRF confirmation | **None.** Original wording; standards cited by id and link (OWASP WSTG, CWE, ASVS) |
| 2026-12-02 | Upstream import batch 1 (`upstream-import-1`): `third_party/skills/` (16 references attached to native host skills; `upstream_skills.py` serving + resolver; `scripts/import_upstream_skills.py`) | the 17 IMPORT-class skills of `references/v2/SKILL_IMPORT_MATRIX.csv`, from pinned clones (`engramsec-research/sources/SOURCE_LOCK.tsv`): pentest-skills @0776970, upstream-claude-bug-bounty @82f4512, claude-active-directory @444b2a0, webapp-testing-checklist @d79e594 (root `SKILL.md` only) | Upstream text kept as on-demand reference, never as native skills; out-of-policy passages replaced with marked omissions (28 across 8 files) | **Yes: 16 files verbatim apart from the omissions, MIT, LICENSE kept per repository, header per file.** `poc-building` was deferred by policy (not imported). Source and output SHA-256 in `third_party/skills/IMPORT_LOCK.json`. |
