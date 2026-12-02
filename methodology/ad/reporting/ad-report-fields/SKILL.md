---
id: ad.reporting.ad-report-fields
schema_version: 2
name: AD report fields (affected principals, path, gates)
description: 'Add AD-specific fields to a verified finding before drafting: affected principals and objects, path
  narrative, demonstrated vs theoretical impact, optional ATT&CK id.'
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: reporting
target_types:
- finding
risk_level: low
priority: 40
triggers:
  all:
  - ad_indicators: true
  - findings:
      status: verified
negative_triggers:
  not:
    findings:
      status: verified
prerequisites:
- when:
    findings:
      status: verified
  text: A verified AD finding
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_show
- finding_update
- finding_capsule
- evidence_verify
capabilities:
  required:
  - finding.manage
  - evidence.manage
requires_artifacts:
- type: finding
  why: verified AD finding
produces_artifacts:
- finding_report_fields
workflow:
  nodes:
  - id: show
    kind: tool
    text: Load the verified finding
    tool: finding_show
  - id: fields
    kind: manual
    text: Write the AD fields (see steps)
    depends_on:
    - show
  - id: update
    kind: tool
    text: Store the fields on the finding
    tool: finding_update
    depends_on:
    - fields
  - id: draft
    kind: skill
    text: Draft the report entry
    skill: reporting.finding.report-draft
    depends_on:
    - update
    optional: true
completion:
  nodes:
  - show
  - fields
  - update
stop_conditions:
- the finding is not verified (route back to ad.validation.ad-finding-validation)
escalation: []
risk_gates: []
context_budget:
  skill_bytes: 3000
  load: on_demand
follow_up:
- reporting.finding.report-draft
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
- source: claude-active-directory engagement-reporting (AD report field set)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Make AD findings actionable for directory owners.

## Enumeration steps
1. `finding_show`; refuse anything not verified.
2. Fields: affected principals/objects (DNs), domain/forest, Tier 0 involvement, path narrative (each hop with its evidence id), demonstrated vs theoretical impact, gates that stopped further testing, remediation owner.
3. Optional ATT&CK id only for demonstrated behaviour (pattern `attack_mapping`).
4. `finding_update`, then `reporting.finding.report-draft`.

## Expected observations
A verified finding with complete AD fields.

## Evidence requirements
An evidence id per hop of the path narrative; `evidence_verify` passes.

## False positives
Graph-only paths written as if exploited.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`reporting.finding.report-draft`.
