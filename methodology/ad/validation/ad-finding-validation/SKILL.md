---
id: ad.validation.ad-finding-validation
schema_version: 2
name: AD finding validation (verdicts and downgrade rules)
description: 'Gate AD candidates before reporting: scope, reproducibility, evidence, demonstrated vs theoretical
  impact, and the AD downgrade situations.'
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: validation
target_types:
- finding
risk_level: low
priority: 60
triggers:
  all:
  - ad_indicators: true
  - findings:
      status:
      - candidate
      - needs_validation
negative_triggers:
  not:
    findings:
      status:
      - candidate
      - needs_validation
prerequisites:
- when:
    findings:
      status:
      - candidate
      - needs_validation
  text: At least one AD candidate finding with evidence
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_list
- finding_show
- evidence_verify
- finding_update
- methodology_route
capabilities:
  required:
  - finding.manage
  - evidence.manage
requires_artifacts:
- type: finding
  why: AD candidate with evidence ids
produces_artifacts:
- finding_verdict
workflow:
  nodes:
  - id: list
    kind: tool
    text: List AD candidates
    tool: finding_list
  - id: integrity
    kind: tool
    text: Evidence chain intact
    tool: evidence_verify
    depends_on:
    - list
  - id: gate
    kind: skill
    text: Generic finding gate
    skill: validation.finding.finding-gate
    depends_on:
    - integrity
  - id: ad_rules
    kind: manual
    text: Apply the AD downgrade situations
    depends_on:
    - gate
  - id: verdict
    kind: tool
    text: Record the verdict with reasons
    tool: finding_update
    depends_on:
    - ad_rules
completion:
  nodes:
  - list
  - integrity
  - gate
  - ad_rules
  - verdict
  requires_finding_state:
  - verified
  - rejected
  - needs_validation
stop_conditions:
- 'proving impact needs a gated action: keep ''impact not demonstrated'''
escalation:
- an unclear verdict stays needs_validation for the operator
risk_gates:
- gate.credential_attack
- gate.lateral_movement
context_budget:
  skill_bytes: 3200
  load: on_demand
follow_up:
- ad.reporting.ad-report-fields
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
- id: claude-active-directory
  title: claude-active-directory (concepts; audited at 444b2a0cfd4b)
  version: 444b2a0cfd4b
  url: https://github.com/Evaluris-Solutions/claude-active-directory
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory finding-validation (verdict set, AD false-positive situations)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Only demonstrated, in-scope, reproducible AD findings reach a report.

## Enumeration steps
1. `finding_list` for AD candidates; `evidence_verify` before any verdict.
2. Run `validation.finding.finding-gate` (scope, replay, evidence, impact).
3. Check the downgrade situations: `methodology_route(action='patterns', query='downgrade')`.
4. Verdict via `finding_update`: PASS (verified), DOWNGRADE (exposure, impact not demonstrated), CHAIN (one narrative), KILL (rejected).

## Expected observations
Every AD candidate has a verdict and reasons.

## Evidence requirements
Evidence ids for the finding and for any blocking condition.

## False positives
See pattern ad.validation.downgrade-situations.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`ad.reporting.ad-report-fields`.
