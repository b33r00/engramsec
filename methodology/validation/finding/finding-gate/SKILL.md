---
id: validation.finding.finding-gate
schema_version: 2
name: Finding validation gate
description: Decide whether a candidate is real, in scope, reproducible and impactful before calling it verified.
version: 2.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: validation
target_types:
- finding
risk_level: low
priority: 85
triggers:
  findings:
    status:
    - candidate
    - unverified
negative_triggers:
  not:
    findings:
      status:
      - candidate
      - unverified
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_show
- scope_check
- http_repeat
- http_diff
- finding_verify
- finding_update
- evidence_verify
capabilities:
  required:
  - finding.manage
  - evidence.manage
  optional:
  - http.replay
  - http.compare
requires_artifacts:
- type: finding
  why: the candidate under review
produces_artifacts:
- finding_verification
workflow:
  nodes:
  - id: scope
    kind: tool
    text: Asset still in scope (central decision)
    tool: scope_check
  - id: reproduce
    kind: tool
    text: Fresh reproduction from stored evidence
    tool: http_repeat
    depends_on:
    - scope
  - id: control
    kind: tool
    text: Negative control without the condition
    tool: http_diff
    depends_on:
    - reproduce
    optional: true
  - id: impact
    kind: manual
    text: Concrete impact and affected property
    depends_on:
    - reproduce
  - id: integrity
    kind: tool
    text: Evidence chain intact
    tool: evidence_verify
    depends_on:
    - reproduce
  - id: decide
    kind: tool
    text: Record verified / dead_end with reasons
    tool: finding_update
    depends_on:
    - impact
    - integrity
completion:
  nodes:
  - scope
  - reproduce
  - impact
  - integrity
  - decide
stop_conditions:
- reproduction needs a state change without approval
escalation:
- impact involves real users' data -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 3000
  reference_bytes: 3400
  load: on_demand
follow_up:
- reporting.finding.report-draft
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: Claude-BugHunter triage-validation
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: pentest-skills poc-building
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: claude-active-directory finding-validation (MIT)
  decision: ADOPT_CONCEPT
  note: verdict mapping; no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Turn a candidate into verified or dead_end with stated reasons.

## Enumeration steps
1. `finding_show` — evidence ids, tool, target.
2. `scope_check` on the affected asset (redirect/CNAME targets are separate decisions).
3. Reproduce with `http_repeat` from stored evidence; safe methods unless approved.
4. Negative control with `http_diff` where it isolates the cause.
5. Real, in scope, reproducible, impactful, not accepted behaviour, evidence intact? Detail:
   `methodology_show(id, reference='validation-checks.md')`.
6. `finding_update` with decision and reasons (disproved: `false_positive` + the cause).

## Expected observations
Most scanner candidates end as dead_end; verified ones reproduce twice.

## Evidence requirements
Reproduction and control evidence ids, the integrity result.

## False positives
Version-only matches, soft-404s, WAF pages, cached responses, the tester's own data.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first and read earlier evidence with `artifact_read`; re-run only when new
information justifies it.

## Follow-up
`reporting.finding.report-draft` for verified findings.
