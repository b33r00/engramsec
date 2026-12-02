---
id: reporting.finding.report-draft
schema_version: 2
name: Report draft from verified findings
description: Draft a report entry (title, asset, steps, impact, evidence, remediation) from a verified finding.
  Drafts are never submitted by EngramSec.
version: 2.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: reporting
target_types:
- finding
risk_level: low
priority: 60
triggers:
  findings:
    status:
    - verified
negative_triggers:
  not:
    findings:
      status:
      - verified
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_capsule
- finding_show
- evidence_verify
- platform
capabilities:
  required:
  - finding.manage
  optional:
  - report.platform_draft
workflow:
  nodes:
  - id: integrity
    kind: tool
    text: Evidence chain verified
    tool: evidence_verify
  - id: capsule
    kind: tool
    text: Compact finding capsule
    tool: finding_capsule
    depends_on:
    - integrity
  - id: draft
    kind: tool
    text: Platform-shaped draft (local file, not submitted)
    tool: platform
    depends_on:
    - capsule
    optional: true
  - id: review
    kind: manual
    text: Operator reviews and submits manually
    depends_on:
    - capsule
completion:
  nodes:
  - integrity
  - capsule
  - review
  requires_finding_state:
  - verified
stop_conditions:
- finding not verified
escalation: []
risk_gates: []
context_budget:
  skill_bytes: 2500
  reference_bytes: 2400
  load: on_demand
follow_up:
- reporting.finding.retest
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: Claude-BugHunter report-writing
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: bugcrowd-reporting
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: finding write-up
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: pentest-skills poc-building (MIT)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- A clear, reproducible, honest report entry.

## Enumeration steps
1. `evidence_verify`.
2. `finding_capsule(id)` for facts.
3. Optional `platform(action='report_draft', finding_id=...)` writes a local draft.
4. Severity is the operator's call; state assumptions.
5. Claims only as far as evidence goes; cold-start steps; remediation with CWE/ASVS id and a retest
   request: `methodology_show(id, reference='claims-and-remediation.md')`.

## Expected observations
Steps a triager can follow; impact tied to evidence.

## Evidence requirements
Evidence ids and hashes referenced from the draft.

## False positives
Do not report scanner output that was never verified, or impact that was only inferred.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`reporting.finding.retest` after a fix.
