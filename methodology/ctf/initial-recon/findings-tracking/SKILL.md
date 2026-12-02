---
id: ctf.initial-recon.findings-tracking
name: Finding verification and tracking (CTF)
description: 'Keep candidate observations honest: verify with enumeration-safe re-runs, mark dead ends, and keep
  evidence attached.'
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: initial-recon
target_types:
- finding
risk_level: low
priority: 55
triggers:
  findings:
    status:
    - candidate
    - unverified
    min: 1
prerequisites: []
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- finding_list
- finding_show
- finding_verify
- finding_update
- finding_capsule
- artifact_read
actions:
- tool: finding_list
  args: verification_status='candidate'
  why: review open candidate observations
follow_up: []
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115 Technical Guide to Information Security Testing and Assessment
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
  sections:
  - 7 Reporting
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [finding.manage, evidence.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Every candidate observation is either verified with evidence, marked false positive, or deprioritised as a dead end.

## Enumeration steps
1. `finding_list verification_status=candidate` and pick high lead_priority first.
2. `finding_show` → read the referenced evidence with `artifact_read` (do not re-scan).
3. Where a benign marker exists, `finding_verify` re-runs the recorded enumeration command (never an exploit).
4. `finding_update` with a note explaining the classification.

## Expected observations
Clear verification status and reasoning per finding.

## Evidence requirements
Verification re-run evidence id or the artifact proving/disproving the observation.

## False positives
Scanner banners, version-only matches (CVE candidates), soft-404 directory hits.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Return to `methodology_next` after reclassification.
