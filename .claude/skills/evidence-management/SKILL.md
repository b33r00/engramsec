---
name: evidence-management
description: >-
  Use when organising, checking or retrieving evidence — "where is the output of the SMB scan", "attach this to the finding", "make a proof capsule", "is the evidence intact", findings without evidence, integrity warnings. Do NOT use for deciding whether a finding is real (finding-validation) or writing the report (reporting).
---

# Evidence management

**Start:** `skill_context('evidence-management')` — findings lacking evidence, integrity issues and open output flags.

## Context needed
An active engagement; artifact ids from searches or findings.

## Workflow
1. Find: `artifact_search('<terms>', target=..., type=...)` → ids + snippets; `artifact_list(doc_type='all')` for an overview. Never read whole outputs by default — use `artifact_metadata(id)`, then `artifact_read(id, field=..., grep=...)`.
2. Relations: `artifact_related(id)` (run ↔ evidence ↔ finding ↔ endpoint/service ↔ hypothesis).
3. Attach: `finding_update(id, add_evidence_ids=[...])` or capture new evidence with `evidence_capture`.
4. Package: `finding_capsule(id)` for a sanitized, reproducible proof.
5. Integrity: `artifact_reindex()` reports modified/removed evidence; reads of modified evidence are refused.

## Interpreting results
`integrity: modified` → treat the artifact as untrusted and tell the user; the original is preserved for investigation (also under `raw/tampered/`). Duplicate content shares one content-addressed id.

## Evidence to keep
Raw evidence is immutable and stays local; secrets are redacted on every read. Never paste credentials into notes.

## Stop / ask
Never edit or delete raw evidence files. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
