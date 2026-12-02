---
id: core.engagement.roe-and-gates
schema_version: 2
name: Rules of engagement and policy gates
description: Explain which actions need operator approval or configuration and which are never offered, before any
  active or state-changing step.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: engagement
target_types:
- engagement
risk_level: low
priority: 90
triggers:
  always: true
negative_triggers:
  skill_status:
    skill: core.engagement.roe-and-gates
    in:
    - completed
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- scope_show
- methodology_route
- config_status
capabilities:
  required:
  - recon.scope_review
workflow:
  nodes:
  - id: rules
    kind: tool
    text: Read program/lab rules recorded in the scope (forbidden tools, rate, ports)
    tool: scope_show
  - id: gates
    kind: tool
    text: List gates and capabilities for this mode
    tool: methodology_route
    depends_on:
    - rules
  - id: ack
    kind: manual
    text: Operator confirms which approval gates apply to this engagement
    depends_on:
    - gates
completion:
  nodes:
  - rules
  - gates
  - ack
stop_conditions:
- a requested action maps to an unsupported gate
escalation:
- unclear program rule -> ask the program/operator; do not infer permission
risk_gates: []
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- core.engagement.kickoff
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory ROE-first rules
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: pentest-skills authorized-use
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Make the approval boundary explicit before testing; nothing here grants permission.

## Enumeration steps
1. `scope_show` — forbidden tools, rate and port limits from the scope file.
2. `methodology_route(action='capabilities')` — capability status and gate per action.
3. Approval gates (`gate.active_scan`, `gate.state_change`, `gate.race_condition`) need an explicit per-action decision; config gates (`gate.oob_interaction`) need operator-owned infrastructure.
4. Unsupported gates (credential attacks, relay/coercion, lateral movement, post-exploitation, destructive tests) have no tool and are never suggested.

## Expected observations
A short list of gates relevant to this engagement and who approves them.

## Evidence requirements
Record the operator's decisions with `session_note`.

## False positives
A skill mentioning an attack class is not permission to perform it.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
Return to `methodology_next`.
