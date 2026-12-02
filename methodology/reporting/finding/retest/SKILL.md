---
id: reporting.finding.retest
schema_version: 2
name: Fix retest
description: Re-check a previously verified finding after a reported fix using the stored reproduction, and record
  fixed / not fixed.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: reporting
target_types:
- finding
risk_level: low
priority: 40
triggers:
  findings:
    status:
    - verified
negative_triggers:
  not:
    findings:
      status:
      - verified
prerequisites:
- when:
    manual: fix reported
  text: The owner reported a fix
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_show
- scope_check
- http_repeat
- http_diff
- finding_update
capabilities:
  required:
  - http.replay
  - finding.manage
  optional:
  - http.compare
workflow:
  nodes:
  - id: scope
    kind: tool
    text: Asset still in scope
    tool: scope_check
  - id: replay
    kind: tool
    text: Replay the stored reproduction
    tool: http_repeat
    depends_on:
    - scope
  - id: compare
    kind: tool
    text: Compare with the original evidence
    tool: http_diff
    depends_on:
    - replay
  - id: record
    kind: tool
    text: Record retest outcome
    tool: finding_update
    depends_on:
    - compare
completion:
  nodes:
  - scope
  - replay
  - compare
  - record
stop_conditions:
- asset left scope
escalation: []
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 2000
  load: on_demand
follow_up: []
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: regression-hunting
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Confirm whether a fix removes the verified behaviour.

## Enumeration steps
1. `scope_check`.
2. `http_repeat` the stored reproduction.
3. `http_diff` against the original response.
4. `finding_update` with the outcome.

## Expected observations
The distinguishing response delta is gone or still present.

## Evidence requirements
New replay and diff ids.

## False positives
Caching or a different account state can hide or fake a fix.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
None.
